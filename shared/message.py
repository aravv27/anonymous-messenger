"""
message.py — Fixed-Size Message Format for RDDMP

Plaintext layout (4096 bytes total):

    [ version (1B) | counter (4B) | next_secret (32B) | next_drop_id (32B) |
      payload_len (2B) | payload (nB) | padding (rest) ]

Functions:
    pack_message()   → 4096-byte plaintext ready for encryption
    unpack_message() → dict with all fields extracted, padding stripped
"""

import os
import struct

MESSAGE_SIZE = 4096  # fixed blob size in bytes

# Header: version(1) + counter(4) + next_secret(32) + next_drop_id(32) + payload_len(2)
HEADER_FORMAT = "!B I 32s 32s H"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 1 + 4 + 32 + 32 + 2 = 71

MAX_PAYLOAD_SIZE = MESSAGE_SIZE - HEADER_SIZE  # 4025 bytes


def pack_message(
    version: int,
    counter: int,
    next_secret: bytes,
    next_drop_id: bytes,
    payload: bytes,
) -> bytes:
    """Serialize and pad a message to a fixed 4096-byte plaintext.

    Args:
        version:      Protocol version (0–255).
        counter:      Monotonically increasing sequence number.
        next_secret:  32-byte next shared secret for the rolling phase.
        next_drop_id: 32-byte next dead-drop identifier.
        payload:      UTF-8 encoded message content.

    Returns:
        Exactly 4096 bytes — header + payload + random padding.

    Raises:
        ValueError: If payload exceeds the maximum allowed size.
    """
    if len(next_secret) != 32:
        raise ValueError(f"next_secret must be 32 bytes, got {len(next_secret)}")
    if len(next_drop_id) != 32:
        raise ValueError(f"next_drop_id must be 32 bytes, got {len(next_drop_id)}")

    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError(
            f"Payload too large: {len(payload)} bytes "
            f"(max {MAX_PAYLOAD_SIZE})"
        )

    header = struct.pack(
        HEADER_FORMAT,
        version,
        counter,
        next_secret,
        next_drop_id,
        len(payload),
    )

    padding_len = MESSAGE_SIZE - HEADER_SIZE - len(payload)
    padding = os.urandom(padding_len)

    return header + payload + padding


def unpack_message(plaintext: bytes) -> dict:
    """Deserialize a fixed-size plaintext back into its fields.

    Args:
        plaintext: Exactly 4096 bytes of decrypted message data.

    Returns:
        dict with keys: version, counter, next_secret, next_drop_id, payload

    Raises:
        ValueError: If plaintext is not exactly MESSAGE_SIZE bytes.
    """
    if len(plaintext) != MESSAGE_SIZE:
        raise ValueError(
            f"Expected {MESSAGE_SIZE} bytes, got {len(plaintext)}"
        )

    version, counter, next_secret, next_drop_id, payload_len = struct.unpack(
        HEADER_FORMAT, plaintext[:HEADER_SIZE]
    )

    payload = plaintext[HEADER_SIZE : HEADER_SIZE + payload_len]

    return {
        "version": version,
        "counter": counter,
        "next_secret": next_secret,
        "next_drop_id": next_drop_id,
        "payload": payload,
    }
