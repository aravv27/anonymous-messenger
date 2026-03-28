"""
client.py — RDDMP CLI Entry Point

Subcommands:
    init     Generate keypair, save state, print public key
    send     Bootstrap or rolling send
    receive  Polling loop for incoming messages
    info     Print current conversation state
"""

import os
import sys
import time
import threading
import argparse
import requests

from client.protocol import RDDMPClient
from client.crypto import derive_bootstrap_drop
from client.cover_traffic import CoverTrafficGenerator

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

SERVER_URL = os.getenv("RDDMP_SERVER", "http://localhost:8000")
POLL_INTERVAL = int(os.getenv("RDDMP_POLL", 5))

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def load_client(state_path: str) -> RDDMPClient:
    """Load client state from disk."""
    if not os.path.exists(state_path):
        print("[RDDMP] No active conversation. Run 'init' first.")
        sys.exit(1)
    return RDDMPClient.load_state(state_path)


def save_client(client: RDDMPClient, state_path: str) -> None:
    """Persist client state to disk."""
    client.save_state(state_path)


def upload_blob(blob: dict, server: str) -> None:
    """POST a blob to the server."""
    resp = requests.post(f"{server}/blob", json=blob)
    if resp.status_code == 201:
        return
    elif resp.status_code == 409:
        print(f"[RDDMP] Error: drop already occupied")
        sys.exit(1)
    else:
        print(f"[RDDMP] Server error: {resp.status_code} {resp.text}")
        sys.exit(1)


def fetch_blob(drop_id: str, server: str) -> dict | None:
    """GET a blob from the server. Returns None on 404."""
    resp = requests.get(f"{server}/blob/{drop_id}")
    if resp.status_code == 200:
        return resp.json()
    elif resp.status_code == 404:
        return None
    else:
        print(f"[RDDMP] Server error: {resp.status_code} {resp.text}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_init(args):
    """Generate keypair, save state, print public key."""
    client = RDDMPClient()
    save_client(client, args.state)
    print(f"[RDDMP] Public key: {client.pk_bytes.hex()}")
    print(f"[RDDMP] State saved to {args.state}")


def cmd_send(args):
    """Send a message — bootstrap if receiver_pk provided, else rolling."""
    cover = CoverTrafficGenerator(args.server)
    cover.start()
    try:
        client = load_client(args.state)
        message = args.message

        if args.to:
            # Bootstrap send
            receiver_pk = bytes.fromhex(args.to)
            blob = client.bootstrap_send(receiver_pk, message)
            upload_blob(blob, args.server)
            save_client(client, args.state)
            print(f"[RDDMP] Bootstrap message sent → drop {blob['drop_id'][:8]}...")
        else:
            # Rolling send
            if client.phase != "rolling":
                print("[RDDMP] No conversation active. Provide --to <receiver_pk> for bootstrap.")
                sys.exit(1)
            blob = client.send(message)
            upload_blob(blob, args.server)
            save_client(client, args.state)
            print(f"[RDDMP] Rolling message sent   → drop {blob['drop_id'][:8]}... (counter: {client.counter - 1})")
    finally:
        cover.stop()


def cmd_receive(args):
    """Poll for incoming messages."""
    cover = CoverTrafficGenerator(args.server)
    cover.start()
    try:
        client = load_client(args.state)

        if client.phase == "bootstrap":
            drop_id = derive_bootstrap_drop(client.pk_bytes).hex()
            is_bootstrap = True
        else:
            drop_id = client.drop_id.hex()
            is_bootstrap = False

        print(f"[RDDMP] Polling drop {drop_id[:8]}... (every {POLL_INTERVAL}s) — Ctrl+C to stop")

        while True:
            blob = fetch_blob(drop_id, args.server)
            if blob is not None:
                if is_bootstrap:
                    message = client.bootstrap_receive(blob)
                else:
                    message = client.receive(blob)
                save_client(client, args.state)
                print(f"[RDDMP] Message received (counter: {client.counter}):")
                print(f'        "{message}"')
                return
            print("[polling...]")
            time.sleep(POLL_INTERVAL)
    except KeyboardInterrupt:
        print("\n[RDDMP] Stopped polling.")
    finally:
        cover.stop()


def cmd_info(args):
    """Print current conversation state."""
    client = load_client(args.state)
    print(f"[RDDMP] Public key:  {client.pk_bytes.hex()}")
    print(f"[RDDMP] Phase:       {client.phase}")
    print(f"[RDDMP] Counter:     {client.counter}")
    if client.secret:
        print(f"[RDDMP] Secret:      {client.secret.hex()[:16]}...")
    if client.drop_id:
        print(f"[RDDMP] Next drop:   {client.drop_id.hex()[:16]}...")


def cmd_chat(args):
    """Interactive chat session with background polling."""
    cover = CoverTrafficGenerator(args.server)
    cover.start()

    client = load_client(args.state)
    lock = threading.Lock()
    stop_event = threading.Event()

    def poll_loop():
        while not stop_event.is_set():
            with lock:
                if client.phase == "bootstrap":
                    drop_id = derive_bootstrap_drop(client.pk_bytes).hex()
                else:
                    drop_id = client.drop_id.hex() if client.drop_id else None
            if drop_id is None:
                stop_event.wait(POLL_INTERVAL)
                continue
            blob = fetch_blob(drop_id, args.server)
            if blob:
                with lock:
                    if client.phase == "bootstrap":
                        msg = client.bootstrap_receive(blob)
                    else:
                        msg = client.receive(blob)
                    save_client(client, args.state)
                print(f"\n[incoming]: {msg}\n> ", end="", flush=True)
            stop_event.wait(POLL_INTERVAL)

    poller = threading.Thread(target=poll_loop, daemon=True)
    poller.start()

    print("[RDDMP] Chat started. Type messages and press Enter. Ctrl+C to exit.")

    try:
        while True:
            message = input("> ")
            if not message.strip():
                continue
            with lock:
                if args.to and client.phase == "bootstrap":
                    blob = client.bootstrap_send(bytes.fromhex(args.to), message)
                else:
                    blob = client.send(message)
                save_client(client, args.state)
            upload_blob(blob, args.server)
            print("[RDDMP] Sent \u2713")
    except (KeyboardInterrupt, EOFError):
        stop_event.set()
        cover.stop()
        print("\n[RDDMP] Exited.")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        prog="rddmp",
        description="Rolling Dead-Drop Messaging Protocol — CLI client",
    )
    parser.add_argument(
        "--state", default="state.json", help="Path to state file (default: state.json)"
    )
    parser.add_argument(
        "--server", default=SERVER_URL, help=f"Server URL (default: {SERVER_URL})"
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # init
    sub.add_parser("init", help="Generate keypair and initialise state")

    # send
    send_p = sub.add_parser("send", help="Send a message")
    send_p.add_argument("message", help="Message text to send")
    send_p.add_argument("--to", default=None, metavar="PK", help="Receiver public key (hex) — required for bootstrap")

    # receive
    sub.add_parser("receive", help="Poll for incoming messages")

    # info
    sub.add_parser("info", help="Print conversation state")

    # chat
    chat_p = sub.add_parser("chat", help="Interactive chat session")
    chat_p.add_argument("--to", default=None, metavar="PK", help="Receiver public key for bootstrap")

    args = parser.parse_args()

    if args.command == "init":
        cmd_init(args)
    elif args.command == "send":
        cmd_send(args)
    elif args.command == "receive":
        cmd_receive(args)
    elif args.command == "info":
        cmd_info(args)
    elif args.command == "chat":
        cmd_chat(args)


if __name__ == "__main__":
    main()
