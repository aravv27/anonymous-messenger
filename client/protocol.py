"""
protocol.py — RDDMP Protocol State Machine

Manages client-side conversation state and implements the four protocol
phases: key generation, bootstrap handshake, rolling messaging, and
state persistence.

Class:
    RDDMPClient — holds identity keypair, shared secret, counter, phase.
"""

import os
import json

from client.crypto import (
    generate_keypair,
    derive_shared_secret,
    derive_key,
    derive_bootstrap_drop,
    derive_drop_id,
    encrypt,
    decrypt,
    ratchet,
)
from shared.message import pack_message, unpack_message

PROTOCOL_VERSION = 0


class RDDMPClient:
    """State machine for one side of an RDDMP conversation."""

    def __init__(self, keypair=None):
        """Initialise the client.

        Args:
            keypair: Optional (sk, pk_bytes) tuple. A fresh X25519 keypair
                     is generated if not provided.
        """
        if keypair is None:
            self.sk, self.pk_bytes = generate_keypair()
        else:
            self.sk, self.pk_bytes = keypair

        # Conversation state — set after bootstrap
        self.secret: bytes | None = None
        self.counter: int = 0
        self.drop_id: bytes | None = None  # where to poll for incoming
        self.phase: str = "bootstrap"      # "bootstrap" | "rolling"

    # ------------------------------------------------------------------
    # Bootstrap phase — sender
    # ------------------------------------------------------------------

    def get_bootstrap_drop(self, receiver_pk_bytes: bytes) -> str:
        """Return the hex-encoded bootstrap drop ID for a receiver."""
        return derive_bootstrap_drop(receiver_pk_bytes).hex()

    def bootstrap_send(self, receiver_pk_bytes: bytes, message: str) -> dict:
        """Create a bootstrap blob to initiate a conversation.

        Args:
            receiver_pk_bytes: Receiver's 32-byte raw public key.
            message:           Plaintext message string.

        Returns:
            dict with keys: drop_id, ephemeral_pk, nonce, ciphertext
            (all hex-encoded, ready for JSON upload to server).
        """
        # Ephemeral keypair for this handshake
        eph_sk, eph_pk_bytes = generate_keypair()

        # Shared secret & encryption key
        shared_secret = derive_shared_secret(eph_sk, receiver_pk_bytes)
        key = derive_key(shared_secret, info=b"rddmp-bootstrap")

        # Next rolling state
        next_secret = os.urandom(32)
        next_drop = derive_drop_id(next_secret, 0)

        # Where to upload this bootstrap blob
        drop_id = derive_bootstrap_drop(receiver_pk_bytes)

        # Pack, encrypt, return
        plaintext = pack_message(
            PROTOCOL_VERSION, 0, next_secret, next_drop, message.encode("utf-8")
        )
        nonce, ciphertext = encrypt(key, plaintext)

        # Transition sender to rolling phase
        self.secret = next_secret
        self.counter = 0
        self.drop_id = derive_drop_id(next_secret, 0)  # where receiver will reply
        self.phase = "rolling"

        return {
            "drop_id": drop_id.hex(),
            "ephemeral_pk": eph_pk_bytes.hex(),
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }

    # ------------------------------------------------------------------
    # Bootstrap phase — receiver
    # ------------------------------------------------------------------

    def bootstrap_receive(self, blob: dict) -> str:
        """Decrypt a bootstrap blob and transition to rolling phase.

        Args:
            blob: dict with keys: ephemeral_pk, nonce, ciphertext (hex).

        Returns:
            Decoded plaintext message string.
        """
        eph_pk_bytes = bytes.fromhex(blob["ephemeral_pk"])
        nonce = bytes.fromhex(blob["nonce"])
        ciphertext = bytes.fromhex(blob["ciphertext"])

        shared_secret = derive_shared_secret(self.sk, eph_pk_bytes)
        key = derive_key(shared_secret, info=b"rddmp-bootstrap")

        plaintext = decrypt(key, nonce, ciphertext)
        msg = unpack_message(plaintext)

        # Adopt rolling state from the message
        self.secret = msg["next_secret"]
        self.counter = 0
        self.drop_id = msg["next_drop_id"]
        self.phase = "rolling"

        return msg["payload"].decode("utf-8")

    # ------------------------------------------------------------------
    # Rolling phase — sender
    # ------------------------------------------------------------------

    def send(self, message: str) -> dict:
        """Create a rolling-phase blob.

        Args:
            message: Plaintext message string.

        Returns:
            dict with keys: drop_id, nonce, ciphertext (hex).

        Raises:
            RuntimeError: If not yet in rolling phase.
        """
        if self.phase != "rolling":
            raise RuntimeError("Cannot send rolling message before bootstrap")

        drop_id = derive_drop_id(self.secret, self.counter)
        key = derive_key(self.secret, info=b"rddmp-rolling")

        next_secret = ratchet(self.secret)
        next_drop = derive_drop_id(next_secret, self.counter + 1)

        plaintext = pack_message(
            PROTOCOL_VERSION,
            self.counter,
            next_secret,
            next_drop,
            message.encode("utf-8"),
        )
        nonce, ciphertext = encrypt(key, plaintext)

        # Advance state
        self.secret = next_secret
        self.counter += 1
        self.drop_id = next_drop  # where to poll for reply

        return {
            "drop_id": drop_id.hex(),
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }

    # ------------------------------------------------------------------
    # Rolling phase — receiver
    # ------------------------------------------------------------------

    def receive(self, blob: dict) -> str:
        """Decrypt a rolling-phase blob and advance state.

        Args:
            blob: dict with keys: nonce, ciphertext (hex).

        Returns:
            Decoded plaintext message string.

        Raises:
            RuntimeError: If not yet in rolling phase.
        """
        if self.phase != "rolling":
            raise RuntimeError("Cannot receive rolling message before bootstrap")

        nonce = bytes.fromhex(blob["nonce"])
        ciphertext = bytes.fromhex(blob["ciphertext"])

        key = derive_key(self.secret, info=b"rddmp-rolling")
        plaintext = decrypt(key, nonce, ciphertext)
        msg = unpack_message(plaintext)

        # Advance state
        self.secret = msg["next_secret"]
        self.counter += 1
        self.drop_id = msg["next_drop_id"]

        return msg["payload"].decode("utf-8")

    # ------------------------------------------------------------------
    # State persistence
    # ------------------------------------------------------------------

    def save_state(self, path: str) -> None:
        """Persist conversation state to a JSON file.

        The private key is hex-encoded. In production this should be
        encrypted with a device-level credential.
        """
        state = {
            "sk": self.sk.private_bytes_raw().hex(),
            "pk": self.pk_bytes.hex(),
            "secret": self.secret.hex() if self.secret else None,
            "counter": self.counter,
            "drop_id": self.drop_id.hex() if self.drop_id else None,
            "phase": self.phase,
        }
        with open(path, "w") as f:
            json.dump(state, f, indent=2)

    @classmethod
    def load_state(cls, path: str) -> "RDDMPClient":
        """Restore an RDDMPClient from a saved JSON state file."""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

        with open(path, "r") as f:
            state = json.load(f)

        sk = X25519PrivateKey.from_private_bytes(bytes.fromhex(state["sk"]))
        pk_bytes = bytes.fromhex(state["pk"])

        client = cls(keypair=(sk, pk_bytes))
        client.secret = bytes.fromhex(state["secret"]) if state["secret"] else None
        client.counter = state["counter"]
        client.drop_id = bytes.fromhex(state["drop_id"]) if state["drop_id"] else None
        client.phase = state["phase"]

        return client
