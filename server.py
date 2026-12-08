"""
server.py - threaded TCP chat server.

Flow for each client (one thread per client):
  1. Server sends HELLO with its RSA public key.
  2. Client replies KEY_EXCHANGE: a fresh AES key, encrypted with that public key.
  3. Server decrypts the AES key with its private key. Now both sides share it.
  4. Client sends MSG packets (AES-GCM encrypted). Server decrypts, prints,
     and answers with an encrypted ACK, or an encrypted NACK if the GCM tag
     check fails. A duplicate seq is not printed again but is ACKed again.

Every event is also pushed to a live web dashboard (dashboard.html) at
http://127.0.0.1:8000 ; see the "Dashboard" section below.

Run:  python server.py                  listen on 127.0.0.1:5050 (this laptop only)
      python server.py --host 0.0.0.0   accept clients from other laptops too
Stop: Ctrl+C
"""

import argparse
import asyncio
import collections
import os
import socket
import threading
import time
from contextlib import asynccontextmanager

import uvicorn
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, WebSocket
from fastapi.responses import FileResponse

from common import (
    HELLO, KEY_EXCHANGE, MSG, ACK, NACK, BYE,
    send_packet, recv_packet, build_packet, parse_packet,
    generate_rsa_keypair, public_key_to_bytes, rsa_decrypt,
    aes_encrypt, aes_decrypt, make_aad,
)

HANDSHAKE_TIMEOUT = 10      # seconds a new client gets to finish the handshake
DASHBOARD_PORT = 8000       # web dashboard (always on 127.0.0.1: it shows decrypted text)

# The server's RSA keypair, made once at startup. The private key never leaves this process.
SERVER_PRIVATE_KEY = generate_rsa_keypair()
SERVER_PUBLIC_PEM = public_key_to_bytes(SERVER_PRIVATE_KEY.public_key())

# Registry of connected clients: client_id -> {"addr": ..., "sock": ..., "key": ...}
# A client is added as soon as it connects ("key" is None until the handshake is
# done), so that shutdown can close every socket, even mid-handshake.
# Many threads read and change this dict at the same time, so every access goes
# through clients_lock. Without the lock, two threads could change it at once and
# corrupt it (a "race condition").
clients = {}
clients_lock = threading.Lock()
next_client_id = 1

# Set when Ctrl+C is pressed. Client threads check it to know that a closed
# socket means "server is shutting down", not "client misbehaved".
shutting_down = threading.Event()

# print() writes the text and the newline separately, so two threads printing at
# the same time can mix their lines together. This lock lets one print finish at a time.
print_lock = threading.Lock()


def log(client_id, text, kind="info", **details):
    """Print one server event, and push the same event to the web dashboard.
    kind is a short label the dashboard uses ("connect", "msg", "ack", ...);
    details are extra fields for it (seq, ciphertext hex, plaintext, ...).
    WHY one function: the terminal and the dashboard always show the same events."""
    t = time.time()
    now = time.strftime('%H:%M:%S', time.localtime(t))
    who = f"client {client_id}" if client_id else "server"
    with print_lock:
        print(f"[{now}] [{who}] {text}", flush=True)
    # The dashboard gets milliseconds too, so fast events stay in a readable order.
    ms_time = f"{now}.{int(t * 1000) % 1000:03d}"
    publish_event({"time": ms_time, "client": client_id, "kind": kind, "text": text, **details})


def short_hex(data, limit=4096):
    """Bytes -> hex text for display, cut after `limit` bytes.
    WHY: a packet can be up to 1 MB; we never want to push 2 MB of hex to a browser.
    Chat messages are far smaller than 4 KB, so in practice the dashboard gets all of it."""
    if len(data) <= limit:
        return data.hex()
    return f"{data[:limit].hex()}... ({len(data)} bytes)"


def gcm_details(nonce, ct, aad):
    """The AES-GCM pieces of one packet, as dashboard fields.
    WHY: the dashboard's expanded row shows each piece the receiver needs:
      nonce = the random 12 bytes sent with the packet (in the header)
      aad   = "TYPE:seq", not sent as data but rebuilt by the receiver and checked by the tag
      tag   = the LAST 16 bytes of the ciphertext: the keyed checksum GCM verifies
    The session key is never included."""
    return {"scheme": "AES-256-GCM", "nonce": nonce.hex(), "aad": aad.decode(),
            "ciphertext": short_hex(ct), "ct_len": len(ct), "tag": ct[-16:].hex()}


def send_encrypted(sock, session_key, ptype, seq):
    """Send an encrypted ACK or NACK for `seq`.
    The body is "<TYPE> <seq>", encrypted with a fresh nonce and aad "<TYPE>:<seq>".
    WHY encrypt it: only the real server knows this client's key, so an attacker
    cannot forge an ACK (fake delivery) or a NACK (fake corruption).
    Returns the dashboard fields (nonce, aad, ciphertext, tag) of what went on the wire."""
    aad = make_aad(ptype, seq)
    nonce, ct = aes_encrypt(session_key, f"{ptype} {seq}".encode(), aad)
    send_packet(sock, build_packet(ptype, seq=seq, nonce=nonce, payload=ct))
    return gcm_details(nonce, ct, aad)


def do_handshake(sock, client_id):
    """Run the key exchange with one client. Returns the AES session key, or
    None if the client did anything unexpected (the reason is logged).
    WHY: no chat messages are accepted until both sides share a secret key."""
    # Step 1: send our public key. Anyone may see it; that is fine, it can only encrypt.
    send_packet(sock, build_packet(HELLO, payload=SERVER_PUBLIC_PEM))
    log(client_id, "sent HELLO with RSA public key", kind="handshake", dir="out", ptype=HELLO,
        plaintext=f"RSA-2048 public key ({len(SERVER_PUBLIC_PEM)} bytes PEM, not secret)")

    # Step 2: the very next packet MUST be KEY_EXCHANGE. Anything else = reject.
    data = recv_packet(sock)
    if data is None:
        log(client_id, "handshake failed: client disconnected before KEY_EXCHANGE", kind="error")
        return None
    header, _nonce, payload = parse_packet(data)
    if header["type"] != KEY_EXCHANGE:
        log(client_id, f"handshake failed: expected KEY_EXCHANGE, got {header['type']}", kind="error")
        return None

    # Step 3: unwrap the AES key with our PRIVATE key. Only we can do this.
    try:
        session_key = rsa_decrypt(SERVER_PRIVATE_KEY, payload)
    except ValueError:
        log(client_id, "handshake failed: could not RSA-decrypt the session key", kind="error")
        return None
    if len(session_key) != 32:      # AES-256 needs exactly 32 bytes
        log(client_id, f"handshake failed: session key is {len(session_key)} bytes, expected 32", kind="error")
        return None

    # We show the RSA ciphertext of the key (what an eavesdropper sees), never the key itself.
    log(client_id, "handshake OK, AES-256 session key received", kind="handshake", dir="in",
        ptype=KEY_EXCHANGE, ciphertext=short_hex(payload), ct_len=len(payload),
        scheme="RSA-2048 OAEP (SHA-256)",
        plaintext="(AES-256 session key: kept secret, not shown)")
    return session_key


def handle_msg(sock, client_id, session_key, seen_seqs, header, nonce, payload):
    """Decrypt one MSG; print it if new, then send an encrypted ACK.
    Raises InvalidTag if the packet was tampered with (caller sends the NACK)."""
    seq, retry = header["seq"], header["retry"]
    aad = make_aad(MSG, seq, retry)
    # aad "MSG:<seq>:<retry>" ties both header numbers to the ciphertext.
    # If anyone changed seq, retry or a single ciphertext bit, this raises InvalidTag.
    plaintext = aes_decrypt(session_key, nonce, payload, aad)
    wire = gcm_details(nonce, payload, aad)

    # We check for duplicates only AFTER decryption succeeded, so a forged packet
    # can never make us send an ACK.
    if seq in seen_seqs:
        # Client retransmitted because our ACK was lost or late. Don't show the
        # message twice, but ACK again so the client stops retransmitting.
        log(client_id, f"duplicate seq={seq} dropped (already delivered), re-sending ACK",
            kind="dup", dir="in", ptype=MSG, seq=seq, retry=retry,
            plaintext="(duplicate, not shown again)", **wire)
    else:
        seen_seqs.add(seq)
        text = plaintext.decode("utf-8", errors="replace")
        # retry comes from the header and is authenticated (it is in the aad),
        # so we can trust it to tell us this is a retransmission.
        note = f" (retransmission {retry})" if retry else ""
        log(client_id, f"MSG seq={seq}{note}: {text!r}", kind="msg", dir="in", ptype=MSG, seq=seq,
            retry=retry, plaintext=text, retransmit=retry > 0, **wire)

    ack_wire = send_encrypted(sock, session_key, ACK, seq)
    log(client_id, f"sent encrypted ACK seq={seq}", kind="ack", dir="out", ptype=ACK, seq=seq,
        plaintext=f"ACK {seq}", **ack_wire)


def handle_client(sock, addr, client_id):
    """Serve one client from connect to disconnect. Runs in its own thread.
    WHY: every possible error is caught here, so one bad client can only ever
    kill its own thread and connection, never the server or other clients."""
    log(client_id, f"connected from {addr[0]}:{addr[1]}", kind="connect", addr=f"{addr[0]}:{addr[1]}")
    with clients_lock:
        clients[client_id] = {"addr": addr, "sock": sock, "key": None}

    try:
        # --- Handshake (with a timeout so a silent client can't hold a thread forever)
        sock.settimeout(HANDSHAKE_TIMEOUT)
        try:
            session_key = do_handshake(sock, client_id)
        except socket.timeout:
            log(client_id, "handshake failed: timed out", kind="error")
            return
        except ValueError as e:         # bad length or malformed packet during handshake
            log(client_id, f"handshake failed: {e}", kind="error")
            return
        if session_key is None:
            return
        sock.settimeout(None)           # handshake done: now wait as long as the user likes

        # The session key is stored ONLY in this client's own registry entry
        # (and in this thread's local variable). No other client can use it.
        with clients_lock:
            clients[client_id]["key"] = session_key
            online = sum(1 for c in clients.values() if c["key"])
        log(client_id, f"registered ({online} client(s) online)", kind="secure")

        # Seqs this client has already delivered. Local to this thread: each
        # client has its own seq numbers starting at 1.
        seen_seqs = set()

        # --- Main loop: one packet per iteration
        while True:
            try:
                data = recv_packet(sock)
            except ValueError as e:
                # A bad LENGTH means we no longer know where packets start and end
                # in the stream, so we can't recover. Drop this client only.
                log(client_id, f"framing error, closing connection: {e}", kind="error")
                return
            if data is None:
                if shutting_down.is_set():
                    log(client_id, "connection closed by server shutdown")
                else:
                    log(client_id, "disconnected")
                return

            header = None
            try:
                header, nonce, payload = parse_packet(data)
                if header["type"] == MSG:
                    handle_msg(sock, client_id, session_key, seen_seqs, header, nonce, payload)
                elif header["type"] == BYE:
                    log(client_id, "sent BYE, closing connection", kind="bye", dir="in", ptype=BYE)
                    return
                else:
                    log(client_id, f"ignored unexpected {header['type']} packet", kind="error")
            except InvalidTag:
                # GCM tag check failed: tampered or corrupted. We never print or
                # use the data; we tell the client to resend with an encrypted NACK.
                seq, retry = header["seq"], header["retry"]
                log(client_id, f"INTEGRITY FAILURE on seq={seq}: GCM tag invalid, packet rejected",
                    kind="tamper", dir="in", ptype=MSG, seq=seq, retry=retry,
                    plaintext="(rejected: GCM tag check failed)",
                    **gcm_details(nonce, payload, make_aad(MSG, seq, retry)))
                nack_wire = send_encrypted(sock, session_key, NACK, seq)
                log(client_id, f"sent encrypted NACK seq={seq}", kind="nack", dir="out", ptype=NACK,
                    seq=seq, plaintext=f"NACK {seq}", **nack_wire)
            except ValueError as e:
                # Malformed header, bad nonce, etc. Framing is still intact (we got
                # a whole packet), so we skip just this packet and keep the client.
                log(client_id, f"malformed packet ignored: {e}", kind="error")

    except OSError as e:
        # Connection reset, broken pipe, or our own shutdown closing the socket.
        if shutting_down.is_set():
            log(client_id, "connection closed by server shutdown")
        else:
            log(client_id, f"connection error: {e}", kind="error")
    finally:
        # Always runs: remove from registry and close the socket.
        with clients_lock:
            clients.pop(client_id, None)
            remaining = len(clients)
        sock.close()
        log(client_id, f"cleaned up ({remaining} client(s) still connected)", kind="disconnect")


# ---------------------------------------------------------------------------
# Dashboard: FastAPI + WebSocket, running in a background thread
# ---------------------------------------------------------------------------
# The problem: our chat server uses normal THREADS that block (recv, accept).
# FastAPI/uvicorn is ASYNC: it runs one "event loop" that juggles all browser
# connections, and asyncio objects are NOT thread-safe; only code running on
# that loop may touch them.
#
# The bridge:
#   1. uvicorn runs in its own thread with its own event loop (dash_loop).
#   2. A client thread calls publish_event(event). That does NOT touch any
#      asyncio object. It only calls dash_loop.call_soon_threadsafe(...),
#      which is asyncio's official "please run this function on the loop
#      soon" mailbox for other threads. It returns immediately.
#   3. On the loop, _broadcast() copies the event into one asyncio.Queue per
#      open browser tab. Each tab's WebSocket task waits on its queue and sends.
#
# Why the chat never slows down:
#   - publish_event only drops a note in the mailbox; it never waits for a browser.
#   - With no browser open, _broadcast just stores the event in a short history.
#   - A slow browser has a full queue: we drop ITS events, nobody else waits.
#   - If the dashboard failed to start, dash_loop is None and publish_event does nothing.

dash_loop = None                          # the dashboard's event loop, once it is running
dash_server = None                        # the uvicorn.Server, so shutdown can stop it
dash_thread = None
# The two below are used ONLY on the dashboard loop thread, so they need no lock.
dash_subscribers = set()                  # one asyncio.Queue per open browser tab
dash_history = collections.deque(maxlen=200)   # recent events, replayed to a new tab
BROWSER_QUEUE_SIZE = 500
chat_address = ""                         # "host:port" the chat server listens on (for the header)
DASHBOARD_HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")


def publish_event(event):
    """Hand one event (a dict) to the dashboard. Safe to call from ANY thread.
    WHY call_soon_threadsafe: asyncio queues may only be touched on their own
    loop; this schedules _broadcast on that loop and returns at once."""
    loop = dash_loop
    if loop is None:
        return                            # dashboard not running: nothing to do
    try:
        loop.call_soon_threadsafe(_broadcast, event)
    except RuntimeError:
        pass                              # loop already closed (we are shutting down)


def _broadcast(event):
    """Runs ON the dashboard loop: remember the event and give it to every open tab."""
    dash_history.append(event)
    for queue in dash_subscribers:
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            pass                          # that tab is too slow; skip it, never block


def _stop_browsers():
    """Runs ON the dashboard loop: put None in every tab's queue = "close now".
    WHY: uvicorn waits for open WebSocket tasks before it exits; this ends them."""
    for queue in dash_subscribers:
        try:
            queue.put_nowait(None)
        except asyncio.QueueFull:
            pass


def client_snapshot():
    """Current client list for a newly opened tab (it missed the older connect events)."""
    with clients_lock:                    # very short: just copies a few fields
        return [{"client": cid, "addr": f"{c['addr'][0]}:{c['addr'][1]}", "secure": c["key"] is not None}
                for cid, c in clients.items()]


@asynccontextmanager
async def lifespan(app):
    """Runs once when uvicorn's loop starts: remember the loop so threads can reach it."""
    global dash_loop
    dash_loop = asyncio.get_running_loop()
    yield
    dash_loop = None


app = FastAPI(lifespan=lifespan)


@app.get("/")
async def index():
    """Serve the dashboard page."""
    return FileResponse(DASHBOARD_HTML)


@app.websocket("/ws")
async def websocket_feed(ws: WebSocket):
    """One open browser tab: send recent history, a client snapshot, then live events."""
    await ws.accept()
    queue = asyncio.Queue(maxsize=BROWSER_QUEUE_SIZE)
    # No "await" between these lines, so no event can slip in between the
    # history copy and the subscription: the tab sees every event exactly once.
    for event in dash_history:
        queue.put_nowait(event)
    queue.put_nowait({"kind": "snapshot", "server": chat_address, "clients": client_snapshot()})
    dash_subscribers.add(queue)
    try:
        while True:
            event = await queue.get()
            if event is None:             # server shutting down
                await ws.close()
                return
            await ws.send_json(event)
    except Exception:
        pass                              # tab closed / connection dropped: just stop
    finally:
        dash_subscribers.discard(queue)


def start_dashboard(port):
    """Start uvicorn in a daemon thread and wait (max 5 s) until it is running.
    WHY a thread: the main thread is busy with accept(); uvicorn has its own loop.
    If port 8000 is taken, the dashboard is skipped but the chat server still runs."""
    global dash_server, dash_thread
    # 127.0.0.1 only, even with --host 0.0.0.0: the dashboard shows DECRYPTED
    # messages, so other machines must not be able to open it.
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    dash_server = uvicorn.Server(config)
    dash_thread = threading.Thread(target=dash_server.run, daemon=True)
    dash_thread.start()
    # Wait until uvicorn is listening, so the first chat events reach the dashboard.
    # If it could not bind the port, its thread ends and we stop waiting.
    deadline = time.time() + 5
    while not dash_server.started and dash_thread.is_alive() and time.time() < deadline:
        time.sleep(0.1)
    if dash_server.started:
        log(None, f"dashboard at http://127.0.0.1:{port}", kind="server")
    else:
        log(None, f"dashboard NOT started (port {port} busy?); chat works without it", kind="error")


def stop_dashboard():
    """Close all browser feeds, then ask uvicorn to exit. Called at shutdown."""
    loop = dash_loop
    if dash_server is None or loop is None:
        return
    try:
        loop.call_soon_threadsafe(_stop_browsers)   # runs AFTER the already queued events
    except RuntimeError:
        pass
    dash_server.should_exit = True        # uvicorn checks this flag regularly
    dash_thread.join(timeout=3)


def shutdown(server_sock, threads):
    """Clean Ctrl+C shutdown: stop accepting, close every client socket, wait
    for the client threads to finish. WHY: no half-open connections, no thread
    killed in the middle of writing a packet."""
    shutting_down.set()
    server_sock.close()                 # stop accepting new clients
    with clients_lock:
        sockets = [c["sock"] for c in clients.values()]
    log(None, f"shutting down: closing {len(sockets)} client connection(s)", kind="shutdown")
    for s in sockets:
        try:
            # shutdown() (not just close()) wakes up the thread blocked in recv()
            # on this socket; that thread then sees the connection end and exits.
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass                        # already closed
    for t in threads:
        t.join(timeout=3)
    log(None, "server shut down cleanly", kind="shutdown")
    stop_dashboard()


def main():
    """Open the listening socket and start one thread per incoming client.
    WHY: threads let many clients chat at once; the main thread only accepts."""
    global next_client_id, chat_address
    parser = argparse.ArgumentParser(description="Secure chat server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (0.0.0.0 = all network interfaces)")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--dashboard-port", type=int, default=DASHBOARD_PORT)
    args = parser.parse_args()

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # TCP over IPv4
    # SO_REUSEADDR lets us restart the server right away without "address already in use".
    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server_sock.bind((args.host, args.port))
    except OSError as e:
        # Most common cause: another program already uses the port. (On macOS,
        # AirPlay Receiver listens on port 5000.)
        log(None, f"cannot listen on {args.host}:{args.port}: {e}")
        server_sock.close()
        return
    server_sock.listen()
    chat_address = f"{args.host}:{args.port}"
    start_dashboard(args.dashboard_port)
    # accept() wakes up every second, so the loop never blocks forever.
    server_sock.settimeout(1.0)
    log(None, f"listening on {args.host}:{args.port} (RSA-2048 keypair ready). Ctrl+C to stop",
        kind="server")

    threads = []
    try:
        while not shutting_down.is_set():
            try:
                client_sock, addr = server_sock.accept()
            except socket.timeout:
                continue                # no new client this second; loop and check again
            client_sock.settimeout(None)
            client_id = next_client_id
            next_client_id += 1         # only the main thread changes this, so no lock needed
            t = threading.Thread(target=handle_client, args=(client_sock, addr, client_id), daemon=True)
            t.start()
            threads = [x for x in threads if x.is_alive()] + [t]   # forget finished threads
    except KeyboardInterrupt:
        log(None, "Ctrl+C received")
    finally:
        shutdown(server_sock, threads)


if __name__ == "__main__":
    main()
