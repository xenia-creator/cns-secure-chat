# CNS AAT1: Secure Reliable Client-Server Chat

## Goal
TCP client-server app where messages are encrypted, integrity-checked, acknowledged, and retransmitted on loss. Must handle multiple clients and be visually demoable. Evaluated on: TCP sockets, encryption before sending, server decrypts and displays, encrypted ACK back, multiple connections, error handling, documentation and output demos.

## Team rule: understandability first
We must be able to explain every line in a viva. So:
1. Simple, readable Python. No clever abstractions, no extra classes unless needed.
2. Every function gets a short comment on WHAT it does and WHY.
3. Mark crypto and protocol lines with a comment explaining the concept in plain words.
4. After each step: stop, summarize what you built, explain the concepts used in simple terms, and tell us how to test it. Wait for our go-ahead before the next step.
5. Project uses a venv at .venv (already set up and activated). Never install globally. If a new package is needed, tell us, we install it in .venv and update requirements.txt. Don't create folders or venvs yourself.
6. Commit at the end of each session, not after each step. Steps within a session stay uncommitted until then.

## Stack
Python 3, socket, threading, `cryptography` library, FastAPI + uvicorn + WebSocket (dashboard), Tkinter (GUIs).

## Files
common.py      framing, packet format, crypto helpers
server.py      threaded TCP server + dashboard events
secure_client.py  SecureClient: client network layer (handshake, send, ACK/retransmit threads), reused by GUI
test_client.py temporary terminal client (uses SecureClient)
client_gui.py  Tkinter chat client
mitm_proxy.py  attacker relay with sniff / tamper / drop
dashboard.html live server view
README.md      architecture, protocol spec, demo script

## Crypto design (hybrid, like TLS)
1. Server makes an RSA-2048 keypair at startup.
2. Client connects, receives the server public key.
3. Client generates a random AES-256 session key, encrypts it with RSA-OAEP, sends it.
4. All later MSG and ACK packets use AES-GCM with a fresh 12 byte nonce per packet.

## Packet format
[4 byte big-endian length][JSON header {type, seq, retry, nonce}]["|" separator or length-split][ciphertext]
MSG AAD = "MSG:seq:retry" (retry 0 = first send, n = nth resend); ACK/NACK AAD = "TYPE:seq".
Types: HELLO, KEY_EXCHANGE, MSG, ACK, NACK, BYE

## Reliability rules
1. Every MSG has a sequence number. ACK echoes it, encrypted.
2. Client waits 3s for ACK, retransmits up to 3 times, then marks failed.
3. GCM tag failure on server = NACK, client resends.
4. Duplicate seq on server = drop silently but re-ACK.

## Ports
Server 5050, dashboard 8000, MITM proxy 6060 (forwards to 5050).
Avoid 5000 (macOS AirPlay Receiver) and 6000 (X11 on Macs).