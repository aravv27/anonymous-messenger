"""
crypto.py — RDDMP Cryptographic Primitives

Provides:
    generate_keypair()        → (private_key, public_key_bytes)
    derive_shared_secret()    → 32-byte shared secret via X25519
    derive_key()              → 32-byte symmetric key via HKDF-SHA256
    encrypt()                 → (nonce, ciphertext) via ChaCha20-Poly1305
    decrypt()                 → plaintext
    derive_bootstrap_drop()   → 32-byte bootstrap dead-drop via SHA-256
    derive_drop_id()          → 32-byte rolling dead-drop via SHA-256
    ratchet()                 → one-way secret advancement via SHA-256
"""

import os
import hashlib

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


# ---------------------------------------------------------------------------
# Phase 1 — Key Generation
# ---------------------------------------------------------------------------

def generate_keypair() -> tuple[X25519PrivateKey, bytes]:
    """Generate an X25519 keypair.

    Returns:
        (private_key, public_key_bytes)  — the raw 32-byte public key is
        returned so it can be shared out-of-band or embedded in messages.
    """
    sk = X25519PrivateKey.generate()
    pk_bytes = sk.public_key().public_bytes_raw()
    return sk, pk_bytes


# ---------------------------------------------------------------------------
# Diffie-Hellman shared secret
# ---------------------------------------------------------------------------

def derive_shared_secret(private_key: X25519PrivateKey, peer_pk_bytes: bytes) -> bytes:
    """Compute the X25519 shared secret.

    Args:
        private_key:   Our X25519 private key object.
        peer_pk_bytes: The peer's 32-byte raw public key.

    Returns:
        32-byte shared secret.
    """
    peer_pk = X25519PublicKey.from_public_bytes(peer_pk_bytes)
    return private_key.exchange(peer_pk)


# ---------------------------------------------------------------------------
# Key derivation (HKDF-SHA256)
# ---------------------------------------------------------------------------

def derive_key(
    shared_secret: bytes,
    info: bytes = b"rddmp-bootstrap",
    salt: bytes | None = None,
    length: int = 32,
) -> bytes:
    """Derive a symmetric key from a shared secret using HKDF-SHA256.

    Args:
        shared_secret: Input keying material (e.g. DH output).
        info:          Context / label string (default: b"rddmp-bootstrap").
        salt:          Optional salt; None uses a zero-filled salt internally.
        length:        Desired output length in bytes (default 32).

    Returns:
        Derived key of ``length`` bytes.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    )
    return hkdf.derive(shared_secret)


# ---------------------------------------------------------------------------
# Authenticated encryption — ChaCha20-Poly1305
# ---------------------------------------------------------------------------

def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Encrypt with ChaCha20-Poly1305.

    A random 12-byte nonce is generated internally and returned alongside
    the ciphertext (which includes the 16-byte Poly1305 tag).

    Args:
        key:       32-byte symmetric key.
        plaintext: Arbitrary-length plaintext bytes.

    Returns:
        (nonce, ciphertext)  — nonce is 12 bytes.
    """
    nonce = os.urandom(12)
    cipher = ChaCha20Poly1305(key)
    ciphertext = cipher.encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Decrypt a ChaCha20-Poly1305 ciphertext.

    Args:
        key:        32-byte symmetric key.
        nonce:      12-byte nonce used during encryption.
        ciphertext: Ciphertext including the Poly1305 tag.

    Returns:
        Decrypted plaintext bytes.

    Raises:
        cryptography.exceptions.InvalidTag: if the tag verification fails.
    """
    cipher = ChaCha20Poly1305(key)
    return cipher.decrypt(nonce, ciphertext, None)


# ---------------------------------------------------------------------------
# Dead-drop ID derivation
# ---------------------------------------------------------------------------

def derive_bootstrap_drop(receiver_pk_bytes: bytes) -> bytes:
    """Derive the one-time bootstrap dead-drop location.

    Drop₀ = SHA-256(receiver_pk_bytes)

    Used exactly once during the handshake phase. After the receiver
    collects the bootstrap message, this drop is permanently abandoned.

    Args:
        receiver_pk_bytes: The receiver's 32-byte raw public key.

    Returns:
        32-byte drop identifier.
    """
    return hashlib.sha256(receiver_pk_bytes).digest()


def derive_drop_id(secret: bytes, counter: int) -> bytes:
    """Derive a rolling dead-drop identifier.

    dropᵢ = SHA-256(secretᵢ ‖ counter)

    Used for all messages after the bootstrap handshake. Each drop is
    used exactly once and abandoned after retrieval.

    Args:
        secret:  Current shared secret.
        counter: Monotonically increasing sequence number.

    Returns:
        32-byte (256-bit) drop identifier.
    """
    return hashlib.sha256(secret + counter.to_bytes(4, "big")).digest()


# ---------------------------------------------------------------------------
# Secret ratchet — forward secrecy
# ---------------------------------------------------------------------------

def ratchet(secret: bytes) -> bytes:
    """Advance the shared secret using a one-way ratchet.

        secret_{i+1} = SHA-256(secretᵢ ‖ "ratchet")

    Because SHA-256 is one-way, compromise of the current secret reveals
    nothing about any previous secret.

    Args:
        secret: Current 32-byte shared secret.

    Returns:
        Next 32-byte shared secret.
    """
    return hashlib.sha256(secret + b"ratchet").digest()
