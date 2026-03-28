"""
server.py — RDDMP Stateless Blob Store

A minimal FastAPI server that stores and serves opaque encrypted blobs
indexed by hash-derived dead-drop identifiers. No user accounts, no
routing tables, no social graph — just write, read+delete, and TTL expiry.
"""

import os
import time
import threading

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

BLOB_TTL_SECONDS = int(os.getenv("RDDMP_TTL", 86400))  # 24h default

# ---------------------------------------------------------------------------
# In-memory store
# ---------------------------------------------------------------------------

store: dict[str, dict] = {}        # drop_id -> {"blob": {...}, "expires_at": float}
store_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------


class BlobUpload(BaseModel):
    drop_id: str                       # hex, 64 chars
    ephemeral_pk: str | None = None    # hex, bootstrap only
    nonce: str                         # hex, 24 chars
    ciphertext: str                    # hex


class BlobResponse(BaseModel):
    ephemeral_pk: str | None = None
    nonce: str
    ciphertext: str


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

app = FastAPI(title="RDDMP Blob Store", version="0.1.0")


@app.post("/blob", status_code=201)
def upload_blob(upload: BlobUpload):
    """Store an encrypted blob at the given drop ID (single-use)."""
    if len(upload.drop_id) != 64 or not all(c in "0123456789abcdef" for c in upload.drop_id):
        raise HTTPException(status_code=400, detail="drop_id must be 64 hex chars")
    with store_lock:
        if upload.drop_id in store:
            raise HTTPException(status_code=409, detail="drop already occupied")
        store[upload.drop_id] = {
            "blob": {
                "ephemeral_pk": upload.ephemeral_pk,
                "nonce": upload.nonce,
                "ciphertext": upload.ciphertext,
            },
            "expires_at": time.time() + BLOB_TTL_SECONDS,
        }
    return {"status": "stored"}


@app.get("/blob/{drop_id}", response_model=BlobResponse)
def retrieve_blob(drop_id: str):
    """Retrieve and delete a blob (read-once semantics).

    If the drop is empty / expired, return a random 4096-byte dummy blob
    with 200 so an observer cannot distinguish hits from misses.
    """
    with store_lock:
        entry = store.pop(drop_id, None)
    if entry is None:
        return {
            "nonce": os.urandom(12).hex(),
            "ciphertext": os.urandom(4112).hex(),   # 4096 + 16-byte tag
        }
    return entry["blob"]


@app.get("/health")
def health():
    """Health check with blob count for debugging."""
    return {"status": "ok", "blobs": len(store)}


# ---------------------------------------------------------------------------
# TTL expiry background thread
# ---------------------------------------------------------------------------

def _expiry_loop():
    """Purge expired blobs every 60 seconds."""
    while True:
        time.sleep(60)
        now = time.time()
        with store_lock:
            expired = [k for k, v in store.items() if v["expires_at"] <= now]
            for k in expired:
                del store[k]


_expiry_thread = threading.Thread(target=_expiry_loop, daemon=True)
_expiry_thread.start()
