# Secure Reliable Client-Server Chat (CNS AAT1)

A TCP chat where every message is **encrypted** (AES-256-GCM), **integrity-checked** (GCM tag),
**acknowledged** with an encrypted ACK, and **retransmitted** if lost or corrupted. A threaded server
handles many clients at once, a live web dashboard shows what the server sees, and a
man-in-the-middle proxy lets you attack the traffic live (tamper, drop, replay).

## Evaluation criteria → where to look

| Criterion | Where | Proof in the demo |
|---|---|---|
| TCP sockets | `common.py` framing, `server.py`, `secure_client.py` | Clients connect on port 5050 |
| Encryption before sending | `secure_client.py` `_transmit` | Proxy shows only ciphertext hex |
| Server decrypts and displays | `server.py` `handle_msg` | Terminal + dashboard show plaintext |
| Encrypted ACK back | `server.py` `send_encrypted` | ACK rows have their own nonce/tag on the dashboard |
| Multiple connections | one thread per client in `server.py` | alice, bob, carol at the same time |
| Error handling | see [Error handling](#error-handling) | Tamper → NACK, drop → RETRY, replay → DUP |
| Documentation + demos | this file, [Demo script](#5-minute-demo-script) | Screenshots below |

## Screenshots

| | |
|---|---|
| ![Dashboard](docs/screenshots/01_dashboard.png) | **01 Dashboard:** the server decrypts and displays messages from several clients at once, each followed by an encrypted ACK. |
| ![Client GUI](docs/screenshots/02_client_gui.png) | **02 Client GUI:** every message gets a sequence number and a verified ACK, and the recovery path (NACK → RESENT, RETRY → ACK) stays visible. |
| ![Proxy tamper](docs/screenshots/03_proxy_tamper.png) | **03 Proxy, tamper:** the attacker sees only ciphertext, and flipping one bit is caught by the GCM tag (server NACK, client resend). |
| ![Proxy drop and replay](docs/screenshots/04_proxy_drop_replay.png) | **04 Proxy, drop + replay:** a dropped packet is recovered by timeout and retransmission, and a replayed packet is recognized as a duplicate and not delivered twice. |
| ![Dashboard expanded row](docs/screenshots/05_dashboard_expanded_row.png) | **05 Dashboard row expanded:** the AES-GCM pieces of one packet (fresh nonce, AAD binding the header, 16 byte tag), with the session key never shown. |

## Architecture

```
 CLIENTS (Tkinter)                ATTACKER                    SERVER  (python server.py)
                                                         ┌──────────────────────────────┐
 ┌───────────────────┐                                   │ main thread: accept()        │
 │ client_gui alice  │────────────── TCP 5050 ──────────►│                              │
 └───────────────────┘                                   │ one thread per client:       │
 ┌───────────────────┐                                   │   handshake (RSA)            │
 │ client_gui bob    │────────────── TCP 5050 ──────────►│   decrypt + verify (AES-GCM) │
 └───────────────────┘                                   │   ACK / NACK / DUP           │
 ┌───────────────────┐          ┌─────────────────┐      │                              │
 │ client_gui carol  │─TCP 6060►│ mitm_proxy.py   │─5050►│ dashboard thread:            │
 │ --port 6060       │          │ sees ciphertext │      │   FastAPI + WebSocket        │
 └───────────────────┘          │ tamper / drop / │      └──────────────┬───────────────┘
                                │ replay          │                     │ every event as JSON
                                └─────────────────┘                     ▼
                                                         ┌──────────────────────────────┐
                                                         │ browser: 127.0.0.1:8000      │
                                                         │ dashboard.html (live log)    │
                                                         └──────────────────────────────┘
```

| File | Role |
|---|---|
| `common.py` | Framing, packet format, RSA + AES-GCM helpers (`python common.py` runs a self-test) |
| `server.py` | Threaded TCP server, handshake, decrypt, ACK/NACK, dedup, dashboard events |
| `secure_client.py` | `SecureClient`: connect, handshake, send, receiver + retransmit threads |
| `client_gui.py` | Tkinter chat window (uses `SecureClient`) |
| `test_client.py` | Terminal client for quick tests (uses `SecureClient`) |
| `mitm_proxy.py` | Attacker relay with a Tkinter window: sniff, tamper, drop, replay |
| `dashboard.html` | Live server view, served by `server.py` on port 8000 |

| Port | Used by |
|---|---|
| 5050 | Chat server (not 5000: macOS AirPlay Receiver) |
| 6060 | MITM proxy, forwards to 5050 (not 6000: X11 on Macs) |
| 8000 | Dashboard, always bound to 127.0.0.1 only (it shows plaintext) |

![Dashboard with two clients](docs/screenshots/01_dashboard.png)

*The dashboard: two clients connected at once, every MSG decrypted on the server and answered with an encrypted ACK.*

## Protocol

### Packet format

```
┌──────────────┬────────────────────────────────────────────────────────┬─────┬──────────────────┐
│ length (4 B) │ JSON header                                            │ "|" │ payload (bytes)  │
│ big-endian   │ {"type":"MSG","seq":7,"retry":0,"nonce":"<base64 12B>"}│     │ ciphertext + tag │
└──────────────┴────────────────────────────────────────────────────────┴─────┴──────────────────┘
```

| Field | Meaning |
|---|---|
| length | Number of bytes after it. TCP is a byte stream, so this is how the receiver knows where a packet ends. Must be 1 B to 1 MB, otherwise the connection is closed. |
| type | One of the packet types below |
| seq | Message number, starts at 1 per connection. ACK/NACK echo it. |
| retry | 0 = first send, n = nth retransmission |
| nonce | Fresh random 12 bytes per encrypted packet (base64) |
| payload | Raw bytes after the first `"\|"`. The header never contains `"\|"`, so splitting once is safe. |

### Packet types

| Type | Direction | Payload | Encrypted? |
|---|---|---|---|
| HELLO | server → client | Server's RSA-2048 public key (PEM) | No (public key is public) |
| KEY_EXCHANGE | client → server | 32 byte AES key, RSA-OAEP encrypted | Yes, RSA |
| MSG | client → server | Chat text `"<name>: <text>"` | Yes, AES-GCM |
| ACK | server → client | `"ACK <seq>"` | Yes, AES-GCM |
| NACK | server → client | `"NACK <seq>"` (tag check failed, please resend) | Yes, AES-GCM |
| BYE | client → server | Empty, "I am closing" | No |

### Associated data (AAD)

AAD is authenticated by the GCM tag but not encrypted. It is rebuilt by the receiver from the readable header,
so **changing any header field breaks the tag**.

| Packet | AAD | Example |
|---|---|---|
| MSG | `MSG:<seq>:<retry>` | `MSG:3:1` |
| ACK | `ACK:<seq>` | `ACK:3` |
| NACK | `NACK:<seq>` | `NACK:3` |

### Message flow

```
client                                   server
  │ ◄──────── HELLO (RSA public key) ──────│  server made an RSA-2048 keypair at startup
  │ ── KEY_EXCHANGE (RSA-OAEP(AES key)) ─► │  only the server can unwrap it
  │                                         │  both now share one AES-256 session key
  │ ── MSG seq=1 retry=0 (AES-GCM) ──────► │  decrypt + verify tag, display
  │ ◄──────── ACK seq=1 (AES-GCM) ─────────│
  │ ── MSG seq=2 (tampered) ─────────────► │  tag fails
  │ ◄──────── NACK seq=2 (AES-GCM) ────────│
  │ ── MSG seq=2 retry=1 (fresh nonce) ──► │  display
  │ ◄──────── ACK seq=2 ───────────────────│
  │ ── BYE ───────────────────────────────►│  close
```

## Crypto design (hybrid, like TLS)

| Piece | What we use | Why |
|---|---|---|
| Key exchange | RSA-2048, made by the server at startup | Solves "how do two strangers share a secret over an open network": anyone can encrypt with the public key, only the server can decrypt |
| RSA padding | OAEP with SHA-256 | Plain RSA is deterministic and attackable; OAEP adds randomness, so the same key encrypts differently each time |
| Session key | Random AES-256 key, new per connection, made by the client | Each client has its own key; one leaked session doesn't expose the others |
| Messages | AES-256-GCM | Fast symmetric encryption **plus** a 16 byte tag that detects any change (confidentiality + integrity in one step) |
| Nonce | 12 random bytes, fresh for every packet (also every retransmission) | GCM breaks if a nonce repeats with the same key; random 96-bit nonces make that practically impossible |
| AAD | `TYPE:seq[:retry]` | Binds the readable header to the ciphertext, so the attacker can't change seq or retry |
| ACK/NACK | Encrypted with the same session key | Only the real server can produce them, so an attacker can't fake "delivered" or "corrupted" |

**Why hybrid?** RSA can share a secret but is slow and only encrypts small data. AES is fast but needs
a shared key first. So RSA is used once to send the AES key, and AES does all the rest.
TLS (HTTPS) uses the same idea.

![Expanded MSG row on the dashboard](docs/screenshots/05_dashboard_expanded_row.png)

*One MSG opened on the dashboard: fresh 12 byte nonce, AAD `MSG:2:0` binding the header, and the 16 byte GCM tag at the end of the ciphertext. The session key is never shown.*

## Reliability rules

| Rule | Value |
|---|---|
| ACK timeout | 3 s, then retransmit (re-encrypted with a fresh nonce, `retry` + 1) |
| Max retransmissions | 3, then the message is marked FAILED |
| Corrupted (tag fails) | Server sends NACK, client resends at once |
| Duplicate seq | Server drops it silently (not displayed again) but ACKs again |
| Connect | 5 attempts, exponential backoff 1, 2, 4, 8 s |

<img src="docs/screenshots/02_client_gui.png" alt="Client GUI with NACK and RETRY recovery" width="420">

*The client GUI keeps each message's recovery path: `NACK → RESENT ✓` after tampering, `RETRY 1/3 → ✓ ACK` after a drop, and a note for the duplicate ACK caused by the replay.*

## Error handling

| Error | How detected | How handled |
|---|---|---|
| Ciphertext tampered (bit flip) | GCM tag check fails (`InvalidTag`) | Server rejects it (never displayed), logs TAMPER, sends encrypted NACK. Client resends. |
| Header seq/retry changed | AAD no longer matches, so the tag fails | Same as above. A changed seq gets a NACK for a seq the client doesn't know, so recovery is by timeout instead (`/badseq`). |
| Packet lost / dropped | No ACK within 3 s | Retransmit up to 3 times, then FAILED |
| ACK lost | No ACK within 3 s | Client retransmits; server sees a duplicate, sends DUP + ACK again |
| Packet replayed | seq already in the server's `seen_seqs` | Dropped (not displayed twice), re-ACKed. Client shows "duplicate ACK ignored". |
| Forged or tampered ACK/NACK | Client's tag check fails | Ignored. The timeout still protects the message. |
| Malformed packet (bad JSON, unknown type, bad nonce) | `parse_packet` raises `ValueError` | Logged and skipped, connection kept |
| Bad length prefix (0 or > 1 MB) | `recv_packet` raises `ValueError` | That connection is closed (stream position is lost). Other clients are unaffected. |
| Wrong handshake (no KEY_EXCHANGE, bad RSA data, key not 32 B) | Checks in `do_handshake` | Client rejected and closed (`test_client.py --bad-handshake`) |
| Silent client during handshake | 10 s socket timeout | Connection closed, thread freed |
| Server not running | `ConnectionRefusedError` | Client retries with backoff, then shows "could not connect" |
| Server dies mid-chat | `recv` returns nothing | Client marks unacknowledged messages FAILED, GUI shows "disconnected" |
| Client crashes | `recv` returns nothing / `OSError` | Server cleans up that client only; others keep chatting |
| Port in use | `bind` fails | Clear message. If only 8000 is busy, the chat runs without the dashboard. |
| Ctrl+C on the server | `KeyboardInterrupt` | Stops accepting, closes every client socket, joins threads |
| Proxy can't reach server | `create_connection` fails | Proxy logs it and closes that client |

## How to run

Setup (once), Python 3.10+ with Tkinter:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

| What | Command |
|---|---|
| Self-test of crypto + framing | `python common.py` |
| Server (+ dashboard on 8000) | `python server.py` (add `--host 0.0.0.0` for other laptops) |
| Dashboard | open http://127.0.0.1:8000 |
| GUI client, direct | `python client_gui.py --name alice --connect` |
| GUI client, through the attacker | `python client_gui.py --port 6060 --name carol --connect` |
| MITM proxy | `python mitm_proxy.py` |
| Terminal client | `python test_client.py` (commands: `/tamper /drop /dup /badseq /garbage /quit`) |
| Misbehaving handshake | `python test_client.py --bad-handshake` |

GUI demo commands typed in the message box (these simulate errors on the client side, without the proxy):
`/tamper <text>`, `/drop <text>`, `/dup <text>`, `/badseq <text>`.

## 5 minute demo script

Open 6 terminals in the project folder and run `source .venv/bin/activate` in each.

| Time | Do (terminal / click) | Say |
|---|---|---|
| 0:00 | **T1:** `python server.py` | "The server makes an RSA-2048 keypair at startup and listens on TCP 5050. A dashboard runs on 8000." |
| 0:15 | Browser: open http://127.0.0.1:8000 | "This is the server's live view: every packet it receives and sends." |
| 0:25 | **T2:** `python client_gui.py --name alice --connect`<br>**T3:** `python client_gui.py --name bob --connect` | "Two clients, two threads on the server. Each did a handshake: got the public key, sent its own AES key encrypted with RSA-OAEP." Point at the two HANDSHAKE rows and the client list. |
| 0:50 | alice sends `hello`, bob sends `hi alice` | "The server decrypts and displays both, then sends an encrypted ACK. The GUI shows ✓ ACK only after it verified that ACK." |
| 1:10 | Dashboard: click alice's MSG row | "Nonce: fresh random 12 bytes. AAD `MSG:1:0` ties the seq to the ciphertext. Tag: the last 16 bytes, the integrity check. The key is never shown." |
| 1:30 | **T4:** `python mitm_proxy.py`<br>**T5:** `python client_gui.py --port 6060 --name carol --connect` | "Carol connects through an attacker. The proxy relays every packet and can see and change them." |
| 1:50 | carol sends `my secret`; in the proxy click the MSG row | "The attacker sees the header (type, seq, nonce) but the payload is gibberish. It also saw the AES key, but only RSA-encrypted." Point at the KEY_EXCHANGE row. |
| 2:20 | Proxy: click **TAMPER NEXT**, carol sends `tamper test` | "One bit flipped. The server's GCM check fails, so it's rejected, never shown. The server sends an encrypted NACK, and the client resends with a fresh nonce." Point at TAMPER + NACK on the dashboard, `NACK → RESENT ✓` in carol's GUI. |
| 3:00 | Proxy: click **DROP NEXT**, carol sends `drop test`, wait 3 s | "The packet never reached the server. No ACK in 3 seconds, so the client retransmits." Point at `RETRY 1/3 → ✓ ACK` and the RETRANSMIT row on the dashboard. |
| 3:30 | Proxy: click **REPLAY LAST** | "The attacker resends a captured packet unchanged. It decrypts fine, but its seq was already delivered, so the server shows DUP, doesn't display it again, and only re-ACKs." Point at DUP on the dashboard, `dup ack` in carol's GUI. |
| 4:00 | **T6:** `python test_client.py --bad-handshake` | "A client that breaks the protocol is rejected; the others are unaffected." |
| 4:15 | **T1:** Ctrl+C | "Clean shutdown: every client socket is closed and threads are joined. The clients notice at once, mark unacknowledged messages FAILED, and nothing hangs." Point at the GUIs showing "disconnected". |
| 4:30 | Show [Known limitations](#known-limitations) | "Our proxy only attacks after the handshake. A real attacker could swap the public key; that's what TLS certificates prevent." |

### What the attacks look like in the proxy

![Proxy with a tampered packet selected](docs/screenshots/03_proxy_tamper.png)

*Tamper (2:20): row #7 had one ciphertext bit flipped. The server answers with a NACK (#8) and the client resends (#9, retry 1). The detail box shows that the attacker only sees the header and ciphertext.*

![Proxy with dropped and replayed packets](docs/screenshots/04_proxy_drop_replay.png)

*Drop and replay (3:00, 3:30): #11 was dropped, and the client retransmits it 3 s later (#12, retry 1). #14 replays #12 byte for byte; the server only re-ACKs it (#15) and does not display it again.*

## Known limitations

| Limitation | Why it matters | How real systems solve it |
|---|---|---|
| **No server authentication (real MITM possible)** | The client trusts whatever public key arrives in HELLO. The proxy could replace it with its **own** key, decrypt the AES key from KEY_EXCHANGE, re-encrypt it with the real server's key and forward it. It would then read and change every message while both sides see valid tags. Our proxy deliberately does not do this, to show the attacks that the crypto *does* stop. | **TLS** sends the public key inside a **certificate** signed by a Certificate Authority the client already trusts. The client checks the signature and that the certificate's name matches the server. The server also signs the handshake with its private key, proving it owns that key. A swapped key fails these checks. Simpler options: pin the server key's fingerprint in the client (like SSH's "known hosts"). |
| New RSA keypair at every server start | Even pinning wouldn't work, because the key changes | Store the keypair in a file (protected) and reuse it |
| No forward secrecy | If the server's private key leaks later, recorded handshakes reveal all old session keys | TLS 1.3 uses ephemeral (EC)Diffie-Hellman per session, so old sessions stay safe |
| No user authentication | Names are just text inside the message; anyone can claim to be "alice" | Login with a password or client certificates |
| BYE is not encrypted | An attacker can inject a BYE and end a session (denial of service, not a data leak) | Encrypt/authenticate control packets too (TLS authenticates its close alert) |
| FAILED ≠ not delivered | If only the ACKs are lost, the message was delivered but the client gives up after 3 retries | Inherent to unreliable networks (Two Generals problem); apps show "not confirmed" |
| Display order follows arrival | A retransmitted seq 2 can be displayed after seq 3 | Buffer and display in seq order |
| Messages go client → server only | The server displays them; they are not relayed to other clients | Add a broadcast step on the server |
| Dashboard has no login | It shows decrypted text | It only listens on 127.0.0.1, so only someone on the server machine can open it |
