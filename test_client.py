"""
test_client.py - TEMPORARY terminal client for testing the server.
All networking lives in secure_client.py (SecureClient); this file is only the
"user interface": read lines from the keyboard, print events.
client_gui.py will use the same SecureClient class.

Run:   python test_client.py                         server on 127.0.0.1:5050
       python test_client.py --host 192.168.1.20     server on another laptop
       python test_client.py --port 6060             go through the MITM proxy (later)
       python test_client.py --bad-handshake         send MSG instead of KEY_EXCHANGE

Commands while chatting:
  any text   send it encrypted (ACK arrives in the background)
  /tamper    first copy has a flipped bit   -> server NACKs -> client resends
  /drop      first copy is "lost"           -> 3 s timeout  -> client retransmits
  /badseq    header seq changed (aad fails) -> NACK for wrong seq, then timeout -> resend
  /dup       same packet sent twice         -> server prints once, ACKs twice
  /garbage   send a packet that is not valid JSON (server ignores it)
  /quit      wait for outstanding ACKs (max 15 s), send BYE, exit
"""

import argparse
import socket
import time

from common import HELLO, MSG, send_packet, recv_packet, build_packet, parse_packet
from secure_client import SecureClient, DEFAULT_PORT

TEST_COMMANDS = {"/tamper": "tamper", "/drop": "drop", "/badseq": "badseq", "/dup": "dup"}


def print_event(kind, seq, text):
    """The SecureClient callback: just print each event with its kind."""
    print(f"  [{kind.upper()}] {text}", flush=True)


def bad_handshake(host, port):
    """Deliberately break the protocol: send MSG where KEY_EXCHANGE is expected.
    WHY: shows the server closing a misbehaving client cleanly."""
    sock = socket.create_connection((host, port))
    header, _, _ = parse_packet(recv_packet(sock))
    print(f"Got {header['type']}; now sending MSG instead of KEY_EXCHANGE")
    send_packet(sock, build_packet(MSG, seq=1, payload=b"not a key"))
    print("Server closed the connection:", recv_packet(sock) is None)
    sock.close()


def main():
    """Parse options, connect, then turn keyboard lines into send() calls."""
    parser = argparse.ArgumentParser(description="Terminal test client")
    parser.add_argument("--host", default="127.0.0.1", help="server address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="server port (6060 = via MITM)")
    parser.add_argument("--bad-handshake", action="store_true", help="misbehave during handshake")
    args = parser.parse_args()

    if args.bad_handshake:
        bad_handshake(args.host, args.port)
        return

    client = SecureClient(args.host, args.port, on_event=print_event)
    try:
        client.connect()
    except ConnectionError as e:
        print(f"Could not connect: {e}")
        return

    print("Type messages (/tamper /drop /badseq /dup /garbage /quit)")
    try:
        while client.is_connected():
            line = input("> ")
            if not client.is_connected():      # server may have gone while we typed
                break
            if line == "/quit":
                # Give in-flight messages a chance to be ACKed (or fail) first.
                deadline = time.time() + 15
                while client.pending_count() and time.time() < deadline:
                    time.sleep(0.1)
                break
            if line == "/garbage":
                client._send_raw(b"this is not json | at all")   # test hook: bypass the protocol
                print("  [TEST] sent garbage packet")
                continue
            if line in TEST_COMMANDS:
                client.send(f"test message for {line}", test_mode=TEST_COMMANDS[line])
            elif line:
                client.send(line)
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        client.close()


if __name__ == "__main__":
    main()
