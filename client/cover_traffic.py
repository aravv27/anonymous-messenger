"""
cover_traffic.py — RDDMP Cover Traffic Generator

Periodically writes dummy encrypted blobs and polls random drop IDs
at randomized intervals. All dummy traffic is computationally
indistinguishable from real messages (same size, random ciphertext).

Runs as background daemon threads — errors never crash the client.
"""

import os
import random
import threading

import requests

# 4096 plaintext + 16 byte Poly1305 tag
DUMMY_CIPHERTEXT_SIZE = 4112


class CoverTrafficGenerator:
    """Background cover traffic to defeat traffic analysis."""

    def __init__(
        self,
        server_url: str,
        write_interval: float = 30,
        read_interval: float = 20,
        jitter: float = 10,
    ):
        self.server_url = server_url
        self.write_interval = write_interval
        self.read_interval = read_interval
        self.jitter = jitter
        self._stop_event = threading.Event()

    def _random_drop_id(self) -> str:
        return os.urandom(32).hex()

    def _make_dummy_blob(self) -> dict:
        return {
            "drop_id": self._random_drop_id(),
            "nonce": os.urandom(12).hex(),
            "ciphertext": os.urandom(DUMMY_CIPHERTEXT_SIZE).hex(),
        }

    def _sleep_with_jitter(self, base: float) -> bool:
        """Sleep for base ± jitter. Returns True if stop was signalled."""
        delay = base + random.uniform(-self.jitter, self.jitter)
        delay = max(1, delay)  # never negative or zero
        return self._stop_event.wait(delay)

    def _write_loop(self):
        while not self._stop_event.is_set():
            if self._sleep_with_jitter(self.write_interval):
                break
            try:
                blob = self._make_dummy_blob()
                requests.post(f"{self.server_url}/blob", json=blob, timeout=5)
            except Exception:
                pass  # cover traffic is best-effort

    def _read_loop(self):
        while not self._stop_event.is_set():
            if self._sleep_with_jitter(self.read_interval):
                break
            try:
                drop_id = self._random_drop_id()
                # Stream and close immediately — no need to download/decrypt
                # the dummy blob the server returns on every GET.
                r = requests.get(
                    f"{self.server_url}/blob/{drop_id}", timeout=5, stream=True
                )
                r.close()
            except Exception:
                pass  # cover traffic is best-effort

    def start(self):
        """Launch write and read loops as daemon threads."""
        self._stop_event.clear()
        threading.Thread(target=self._write_loop, daemon=True).start()
        threading.Thread(target=self._read_loop, daemon=True).start()

    def stop(self):
        """Signal both loops to exit on next iteration."""
        self._stop_event.set()
