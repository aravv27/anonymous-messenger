# RDDMP — Rolling Dead-Drop Messaging Protocol

A metadata-resistant asynchronous messaging protocol that eliminates persistent server-side identities and observable routing patterns. Messages are exchanged via hash-derived dead-drop locations with continuously rotating shared secrets, making conversations structurally unlinkable.

## Architecture

```
client/
├── crypto.py          # X25519 key exchange, HKDF, ChaCha20-Poly1305, ratchet
├── protocol.py        # RDDMPClient state machine (bootstrap + rolling phases)
├── cover_traffic.py   # Background dummy blob injection + random polling
└── client.py          # CLI entry point (init, send, receive, chat, info)
server/
└── server.py          # FastAPI stateless blob store with TTL expiry
shared/
└── message.py         # Fixed-size 4096-byte message format with padding
```

## Security Properties

| Property | Mechanism |
|---|---|
| **Confidentiality** | ChaCha20-Poly1305 AEAD encryption |
| **Forward Secrecy** | One-way SHA-256 ratchet: `secret_{i+1} = SHA-256(secretᵢ ‖ "ratchet")` |
| **Unlinkability** | Each dead-drop ID is a fresh SHA-256 hash, used exactly once |
| **Identity Elimination** | Server holds no user accounts, no social graph, no routing tables |
| **Metadata Minimisation** | Fixed 4096-byte messages + cover traffic at randomised intervals |

## Setup

```bash
pip install -r requirements.txt
```

## Usage

### 1. Start the server

```bash
uvicorn server.server:app --host 0.0.0.0 --port 8000
```

### 2. Initialise two clients (separate terminals)

```bash
# Terminal 1 — Alice
python -m client.client --state alice.json init
# [RDDMP] Public key: a3f2...

# Terminal 2 — Bob
python -m client.client --state bob.json init
# [RDDMP] Public key: 9c1a...
```

### 3. Interactive chat

```bash
# Bob initiates (needs Alice's public key for bootstrap)
python -m client.client --state bob.json chat --to <alice_pk>

# Alice joins (no --to needed, she polls her bootstrap drop)
python -m client.client --state alice.json chat
```

### 4. Single message mode

```bash
# Bob sends bootstrap message to Alice
python -m client.client --state bob.json send "hello" --to <alice_pk>

# Alice receives
python -m client.client --state alice.json receive

# Subsequent messages (rolling phase, no --to needed)
python -m client.client --state alice.json send "hey back"
python -m client.client --state bob.json receive
```

### 5. Check state

```bash
python -m client.client --state alice.json info
```

## Protocol Flow

```
Phase 1 — Key Generation
  Each client generates an X25519 identity keypair (never leaves device).

Phase 2 — Bootstrap Handshake
  Bob computes Drop₀ = SHA-256(Alice_pk), performs DH with an ephemeral key,
  encrypts the first message (containing next_secret + next_drop_id), and
  uploads to Drop₀. Alice polls Drop₀, decrypts, and both transition to rolling.

Phase 3 — Rolling Dead-Drop Messaging
  Each message derives a fresh drop ID and encryption key from the current secret.
  The encrypted payload embeds the next secret and next drop, advancing the ratchet.
  Every drop is used exactly once — no two messages share an observable identifier.

Phase 4 — Cover Traffic
  Both clients continuously write dummy blobs and poll random drops at randomised
  intervals. Dummy traffic is computationally indistinguishable from real messages
  (identical size, random ciphertext). This defeats traffic analysis.
```

## Message Format

All messages are padded to exactly 4096 bytes before encryption:

```
[ version (1B) | counter (4B) | next_secret (32B) | next_drop_id (32B) |
  payload_len (2B) | payload (nB) | padding (rest) ]
```

## Configuration

| Environment Variable | Default | Description |
|---|---|---|
| `RDDMP_SERVER` | `http://localhost:8000` | Server URL |
| `RDDMP_POLL` | `5` | Polling interval (seconds) |
| `RDDMP_TTL` | `86400` | Blob TTL on server (seconds) |

## Known Limitations

- **Polling-based** — delivery latency is determined by poll interval, not real-time push
- **No group messaging** — current design is strictly two-party
- **No network anonymity** — IP-level correlation possible without Tor/mixnet integration
- **Terminal chat UX** — incoming messages during typing cause visual overlap (inherent to pure terminal I/O)
- **Cover traffic overhead** — increases network/storage load proportionally to active clients
- **No anti-spam/DoS** — proof-of-work or rate-limiting tokens deferred to future version
