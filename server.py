"""
server.py - threaded TCP chat server.

Flow for each client (one thread per client):
  1. Server sends HELLO with its RSA public key.
  2. Client replies KEY_EXCHANGE: a fresh AES key, encrypted with that public key.
  3. Server decrypts the AES key with its private key. Now both sides share it.
  4. Client sends MSG packets (AES-GCM encrypted). Server decrypts, prints,
     and answers with an encrypted ACK, or an encrypted NACK if the GCM tag
     check fails. A duplicate seq is not printed again but is ACKed again.

Run:  python server.py                  listen on 127.0.0.1:5050 (this laptop only)
      python server.py --host 0.0.0.0   accept clients from other laptops too
Stop: Ctrl+C
"""

import argparse
import socket
import threading
import time

from cryptography.exceptions import InvalidTag

from common import (
    HELLO, KEY_EXCHANGE, MSG, ACK, NACK, BYE,
    send_packet, recv_packet, build_packet, parse_packet,
    generate_rsa_keypair, public_key_to_bytes, rsa_decrypt,
    aes_encrypt, aes_decrypt, make_aad,
)

HANDSHAKE_TIMEOUT = 10      # seconds a new client gets to finish the handshake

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


def log(client_id, text):
    """Print one server event with a timestamp and the client it belongs to.
    WHY: with many threads printing at once, a consistent format keeps the output readable."""
    who = f"client {client_id}" if client_id else "server"
    with print_lock:
        print(f"[{time.strftime('%H:%M:%S')}] [{who}] {text}", flush=True)


def send_encrypted(sock, session_key, ptype, seq):
    """Send an encrypted ACK or NACK for `seq`.
    The body is "<TYPE> <seq>", encrypted with a fresh nonce and aad "<TYPE>:<seq>".
    WHY encrypt it: only the real server knows this client's key, so an attacker
    cannot forge an ACK (fake delivery) or a NACK (fake corruption)."""
    nonce, ct = aes_encrypt(session_key, f"{ptype} {seq}".encode(), make_aad(ptype, seq))
    send_packet(sock, build_packet(ptype, seq=seq, nonce=nonce, payload=ct))


def do_handshake(sock, client_id):
    """Run the key exchange with one client. Returns the AES session key, or
    None if the client did anything unexpected (the reason is logged).
    WHY: no chat messages are accepted until both sides share a secret key."""
    # Step 1: send our public key. Anyone may see it; that is fine, it can only encrypt.
    send_packet(sock, build_packet(HELLO, payload=SERVER_PUBLIC_PEM))
    log(client_id, "sent HELLO with RSA public key")

    # Step 2: the very next packet MUST be KEY_EXCHANGE. Anything else = reject.
    data = recv_packet(sock)
    if data is None:
        log(client_id, "handshake failed: client disconnected before KEY_EXCHANGE")
        return None
    header, _nonce, payload = parse_packet(data)
    if header["type"] != KEY_EXCHANGE:
        log(client_id, f"handshake failed: expected KEY_EXCHANGE, got {header['type']}")
        return None

    # Step 3: unwrap the AES key with our PRIVATE key. Only we can do this.
    try:
        session_key = rsa_decrypt(SERVER_PRIVATE_KEY, payload)
    except ValueError:
        log(client_id, "handshake failed: could not RSA-decrypt the session key")
        return None
    if len(session_key) != 32:      # AES-256 needs exactly 32 bytes
        log(client_id, f"handshake failed: session key is {len(session_key)} bytes, expected 32")
        return None

    log(client_id, "handshake OK, AES-256 session key received")
    return session_key


def handle_msg(sock, client_id, session_key, seen_seqs, header, nonce, payload):
    """Decrypt one MSG; print it if new, then send an encrypted ACK.
    Raises InvalidTag if the packet was tampered with (caller sends the NACK)."""
    seq = header["seq"]
    # aad "MSG:<seq>" ties the seq in the readable header to the ciphertext.
    # If anyone changed the seq or a single ciphertext bit, this raises InvalidTag.
    plaintext = aes_decrypt(session_key, nonce, payload, make_aad(MSG, seq))

    # We check for duplicates only AFTER decryption succeeded, so a forged packet
    # can never make us send an ACK.
    if seq in seen_seqs:
        # Client retransmitted because our ACK was lost or late. Don't show the
        # message twice, but ACK again so the client stops retransmitting.
        log(client_id, f"duplicate seq={seq} dropped (already delivered), re-sending ACK")
    else:
        seen_seqs.add(seq)
        text = plaintext.decode("utf-8", errors="replace")
        log(client_id, f"MSG seq={seq}: {text!r}")

    send_encrypted(sock, session_key, ACK, seq)
    log(client_id, f"sent encrypted ACK seq={seq}")


def handle_client(sock, addr, client_id):
    """Serve one client from connect to disconnect. Runs in its own thread.
    WHY: every possible error is caught here, so one bad client can only ever
    kill its own thread and connection, never the server or other clients."""
    log(client_id, f"connected from {addr[0]}:{addr[1]}")
    with clients_lock:
        clients[client_id] = {"addr": addr, "sock": sock, "key": None}

    try:
        # --- Handshake (with a timeout so a silent client can't hold a thread forever)
        sock.settimeout(HANDSHAKE_TIMEOUT)
        try:
            session_key = do_handshake(sock, client_id)
        except socket.timeout:
            log(client_id, "handshake failed: timed out")
            return
        except ValueError as e:         # bad length or malformed packet during handshake
            log(client_id, f"handshake failed: {e}")
            return
        if session_key is None:
            return
        sock.settimeout(None)           # handshake done: now wait as long as the user likes

        # The session key is stored ONLY in this client's own registry entry
        # (and in this thread's local variable). No other client can use it.
        with clients_lock:
            clients[client_id]["key"] = session_key
            online = sum(1 for c in clients.values() if c["key"])
        log(client_id, f"registered ({online} client(s) online)")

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
                log(client_id, f"framing error, closing connection: {e}")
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
                    log(client_id, "sent BYE, closing connection")
                    return
                else:
                    log(client_id, f"ignored unexpected {header['type']} packet")
            except InvalidTag:
                # GCM tag check failed: tampered or corrupted. We never print or
                # use the data; we tell the client to resend with an encrypted NACK.
                seq = header["seq"]
                log(client_id, f"INTEGRITY FAILURE on seq={seq}: GCM tag invalid, packet rejected")
                send_encrypted(sock, session_key, NACK, seq)
                log(client_id, f"sent encrypted NACK seq={seq}")
            except ValueError as e:
                # Malformed header, bad nonce, etc. Framing is still intact (we got
                # a whole packet), so we skip just this packet and keep the client.
                log(client_id, f"malformed packet ignored: {e}")

    except OSError as e:
        # Connection reset, broken pipe, or our own shutdown closing the socket.
        if shutting_down.is_set():
            log(client_id, "connection closed by server shutdown")
        else:
            log(client_id, f"connection error: {e}")
    finally:
        # Always runs: remove from registry and close the socket.
        with clients_lock:
            clients.pop(client_id, None)
            remaining = len(clients)
        sock.close()
        log(client_id, f"cleaned up ({remaining} client(s) still connected)")


def shutdown(server_sock, threads):
    """Clean Ctrl+C shutdown: stop accepting, close every client socket, wait
    for the client threads to finish. WHY: no half-open connections, no thread
    killed in the middle of writing a packet."""
    shutting_down.set()
    server_sock.close()                 # stop accepting new clients
    with clients_lock:
        sockets = [c["sock"] for c in clients.values()]
    log(None, f"shutting down: closing {len(sockets)} client connection(s)")
    for s in sockets:
        try:
            # shutdown() (not just close()) wakes up the thread blocked in recv()
            # on this socket; that thread then sees the connection end and exits.
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass                        # already closed
    for t in threads:
        t.join(timeout=3)
    log(None, "server shut down cleanly")


def main():
    """Open the listening socket and start one thread per incoming client.
    WHY: threads let many clients chat at once; the main thread only accepts."""
    global next_client_id
    parser = argparse.ArgumentParser(description="Secure chat server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (0.0.0.0 = all network interfaces)")
    parser.add_argument("--port", type=int, default=5050)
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
    # accept() wakes up every second, so the loop never blocks forever.
    server_sock.settimeout(1.0)
    log(None, f"listening on {args.host}:{args.port} (RSA-2048 keypair ready). Ctrl+C to stop")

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
