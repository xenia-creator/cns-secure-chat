"""
secure_client.py - the client's network layer, as one reusable class.

SecureClient does everything except the user interface:
  - connect (with retry + backoff if the server is not up yet)
  - handshake (get RSA public key, send RSA-encrypted AES key)
  - send(text): encrypt + send, returns at once (NON-blocking)
  - a background RECEIVER thread that handles ACK / NACK / BYE
  - a background RETRANSMIT thread that resends messages with no ACK after 3 s

The user interfaces (test_client.py and client_gui.py) only call
connect / send / close and get told what happens through one callback:

    on_event(kind, seq, text)

kind is one of: "info", "sent", "ack", "nack", "retransmit", "failed",
"error", "disconnected". seq is the message number (or None).

NOTE: on_event is called from the background threads. A Tkinter GUI must not
touch widgets from another thread, so the GUI should put events in a
queue.Queue and read them with root.after(). Printing (test_client.py) is fine.
"""

import socket
import threading
import time

from cryptography.exceptions import InvalidTag

from common import (
    HELLO, KEY_EXCHANGE, MSG, ACK, NACK, BYE,
    send_packet, recv_packet, build_packet, parse_packet,
    public_key_from_bytes, rsa_encrypt,
    generate_aes_key, aes_encrypt, aes_decrypt, make_aad,
)

DEFAULT_PORT = 5050      # server port (not 5000: macOS AirPlay Receiver uses it)
ACK_TIMEOUT = 3.0        # seconds to wait for an ACK before retransmitting
MAX_RETRIES = 3          # retransmissions per message before we mark it failed
CONNECT_ATTEMPTS = 5     # connection tries (waits 1, 2, 4, 8 s between them)
HANDSHAKE_TIMEOUT = 10   # seconds the server gets to complete the handshake
CHECK_INTERVAL = 0.2     # how often the retransmit thread looks for expired messages


class SecureClient:
    """One encrypted, reliable connection to the chat server."""

    def __init__(self, host="127.0.0.1", port=DEFAULT_PORT, on_event=None):
        """Store settings only; nothing touches the network until connect()."""
        self.host = host
        self.port = port
        self.on_event = on_event or (lambda kind, seq, text: None)
        self.sock = None
        self.session_key = None
        self.next_seq = 1

        # Messages sent but not yet ACKed: seq -> {"text", "sent_at", "retries"}.
        # Three threads use it (user's send, receiver, retransmitter), so it is
        # only touched while holding pending_lock.
        self.pending = {}
        self.pending_lock = threading.Lock()

        # Several threads may send on the socket at once (new message, resend
        # after NACK, resend after timeout). Without this lock the bytes of two
        # packets could interleave on the wire and break the framing.
        self.send_lock = threading.Lock()

        # Set when we are shutting down; background threads check it and stop.
        self.stop_event = threading.Event()
        self.threads = []

    # ------------------------------------------------------------------ public

    def connect(self):
        """Connect (retrying with exponential backoff), do the handshake, start
        the background threads. Raises ConnectionError if it cannot.
        Blocks for up to ~15 s, so a GUI should call it from a worker thread."""
        delay = 1
        for attempt in range(1, CONNECT_ATTEMPTS + 1):
            try:
                self.sock = socket.create_connection((self.host, self.port), timeout=5)
                break
            except OSError as e:     # ConnectionRefusedError (server down), timeout, no route...
                if attempt == CONNECT_ATTEMPTS:
                    raise ConnectionError(f"could not connect after {attempt} attempts: {e}")
                self._emit("info", None, f"connect attempt {attempt} failed ({e}), retrying in {delay}s")
                time.sleep(delay)
                delay *= 2           # exponential backoff: don't hammer a server that's down
        self._emit("info", None, f"connected to {self.host}:{self.port}")

        self.sock.settimeout(HANDSHAKE_TIMEOUT)
        try:
            self._handshake()
        except (OSError, ValueError) as e:      # socket.timeout is a kind of OSError
            self.sock.close()
            raise ConnectionError(f"handshake failed: {e}")
        self.sock.settimeout(None)  # after the handshake, wait for packets as long as needed

        # daemon=True: these threads never keep the program alive on their own.
        for target in (self._receive_loop, self._retransmit_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self.threads.append(t)

    def send(self, text, test_mode=None):
        """Encrypt and send one chat message. Returns its seq straight away; the
        ACK (or failure) is reported later through on_event.
        test_mode (for demos only, affects the FIRST transmission only):
          "tamper" flip a ciphertext bit   -> server NACKs -> we resend
          "drop"   don't send at all       -> no ACK -> timeout -> we resend
          "badseq" header seq != real seq  -> tag fails, NACK for the wrong seq -> timeout -> resend
          "dup"    send the packet twice   -> server prints once, ACKs twice"""
        if not self.is_connected():
            raise ConnectionError("not connected")
        with self.pending_lock:
            seq = self.next_seq
            self.next_seq += 1
            # Store the PLAINTEXT, not the packet: every retransmit is re-encrypted
            # with a fresh nonce (see _retransmit for why).
            self.pending[seq] = {"text": text, "sent_at": time.time(), "retries": 0}

        if test_mode == "drop":
            self._emit("sent", seq, f"[TEST] seq={seq} 'lost' in the network (not actually sent)")
        else:
            self._transmit(seq, text, test_mode)
        return seq

    def is_connected(self):
        """True after a successful connect() and until close() or connection loss."""
        return self.session_key is not None and not self.stop_event.is_set()

    def pending_count(self):
        """How many messages are still waiting for an ACK."""
        with self.pending_lock:
            return len(self.pending)

    def close(self):
        """Say BYE, close the socket, stop the background threads."""
        was_connected = self.is_connected()
        self.stop_event.set()
        if self.sock is None:
            return
        if was_connected:
            try:
                self._send_raw(build_packet(BYE))
            except OSError:
                pass                 # server already gone: nothing to say goodbye to
        try:
            # shutdown() wakes up the receiver thread, which is blocked in recv().
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        for t in self.threads:
            if t is not threading.current_thread():
                t.join(timeout=2)
        self._emit("info", None, "connection closed")

    # ---------------------------------------------------------------- internal

    def _emit(self, kind, seq, text):
        """Report an event to the UI. A buggy callback must not kill our threads."""
        try:
            self.on_event(kind, seq, text)
        except Exception as e:
            print(f"on_event callback raised: {e!r}")

    def _handshake(self):
        """Get the server's RSA public key, make an AES key, send it RSA-encrypted.
        WHY: afterwards both sides share a secret key that never crossed the
        network in readable form."""
        data = recv_packet(self.sock)
        if data is None:
            raise ValueError("server closed the connection during handshake")
        header, _nonce, payload = parse_packet(data)
        if header["type"] != HELLO:
            raise ValueError(f"expected HELLO, got {header['type']}")
        server_public_key = public_key_from_bytes(payload)   # ValueError if not a valid key

        session_key = generate_aes_key()                          # fresh random AES-256 key
        wrapped_key = rsa_encrypt(server_public_key, session_key)  # only the server can unwrap it
        self._send_raw(build_packet(KEY_EXCHANGE, payload=wrapped_key))
        self.session_key = session_key
        self._emit("info", None, "handshake done: AES-256 session key sent with RSA-OAEP")

    def _send_raw(self, data):
        """Send one packet while holding send_lock, so packets never interleave."""
        with self.send_lock:
            send_packet(self.sock, data)

    def _transmit(self, seq, text, test_mode=None, retry=0):
        """Encrypt `text` as MSG `seq` with a FRESH nonce and send it.
        retry = 0 on the first send, n on the nth retransmission (shown to the server)."""
        # aad "MSG:<seq>:<retry>" ties both header numbers to the ciphertext:
        # changing either one breaks the tag.
        nonce, ct = aes_encrypt(self.session_key, text.encode("utf-8"), make_aad(MSG, seq, retry))
        header_seq = seq
        if test_mode == "tamper":
            ct = bytes([ct[0] ^ 0x01]) + ct[1:]      # flip 1 bit, like an attacker on the wire
        if test_mode == "badseq":
            header_seq = seq + 100                    # header lies about the seq
        packet = build_packet(MSG, seq=header_seq, nonce=nonce, payload=ct, retry=retry)

        self._send_raw(packet)
        note = f" [TEST {test_mode}]" if test_mode else ""
        self._emit("sent", seq, f"sent seq={seq}{note}, ciphertext {ct[:8].hex()}...")
        if test_mode == "dup":
            self._send_raw(packet)                    # exact same packet again
            self._emit("sent", seq, f"[TEST dup] sent seq={seq} a second time")

    def _retransmit(self, seq, reason):
        """Resend message `seq`, or mark it failed if it has used all its retries.
        Called by the retransmit thread (reason "timeout") and the receiver (reason "NACK").
        WHY re-encrypt instead of resending the stored bytes: resending the exact
        same nonce+ciphertext would actually be safe (nonce reuse is only dangerous
        with DIFFERENT plaintexts), but re-encrypting keeps one simple rule,
        "every packet on the wire has a fresh nonce", and it is what makes the
        NACK case work: if the bytes were damaged in transit, we send a clean copy."""
        with self.pending_lock:
            entry = self.pending.get(seq)
            if entry is None:
                return               # ACK already arrived (or already failed): nothing to do
            if reason == "timeout" and time.time() - entry["sent_at"] < ACK_TIMEOUT:
                return               # it was just resent after a NACK; give that a chance
            if entry["retries"] >= MAX_RETRIES:
                del self.pending[seq]
                give_up = True
            else:
                entry["retries"] += 1
                entry["sent_at"] = time.time()
                give_up = False
                retries, text = entry["retries"], entry["text"]

        if give_up:
            self._emit("failed", seq, f"seq={seq} FAILED: no ACK after {MAX_RETRIES} retransmissions")
            return
        self._emit("retransmit", seq,
                   f"{reason}: resending seq={seq} (retry {retries}/{MAX_RETRIES}, fresh nonce)")
        try:
            self._transmit(seq, text, retry=retries)
        except OSError as e:
            self._emit("error", seq, f"resend of seq={seq} failed: {e}")

    def _receive_loop(self):
        """Background thread: read packets from the server and act on them.
        WHY a thread: the UI must never freeze while we wait for the network."""
        while not self.stop_event.is_set():
            try:
                data = recv_packet(self.sock)
            except (OSError, ValueError) as e:     # reset connection / bad framing
                if not self.stop_event.is_set():
                    self._connection_lost(f"receive error: {e}")
                return
            if data is None:
                if not self.stop_event.is_set():
                    self._connection_lost("server closed the connection")
                return

            try:
                header, nonce, payload = parse_packet(data)
                ptype, seq = header["type"], header["seq"]
                if ptype in (ACK, NACK):
                    # ACK/NACK are encrypted with aad "<type>:<seq>". If this decrypts,
                    # it really came from the server (only it has our key) and the
                    # seq/type in the header were not changed.
                    plaintext = aes_decrypt(self.session_key, nonce, payload, make_aad(ptype, seq))
                    if plaintext != f"{ptype} {seq}".encode():
                        raise ValueError(f"{ptype} body does not match its seq")
                    if ptype == ACK:
                        self._handle_ack(seq)
                    else:
                        self._emit("nack", seq, f"NACK for seq={seq}: server says it arrived corrupted")
                        self._retransmit(seq, "NACK")
                elif ptype == BYE:
                    self._connection_lost("server said BYE")
                    return
                else:
                    self._emit("error", seq, f"ignored unexpected {ptype} packet")
            except InvalidTag:
                self._emit("error", None, "received ACK/NACK failed integrity check: ignored (forged?)")
            except ValueError as e:
                self._emit("error", None, f"malformed packet from server ignored: {e}")

    def _handle_ack(self, seq):
        """A valid ACK: that message is delivered, stop tracking it."""
        with self.pending_lock:
            entry = self.pending.pop(seq, None)
        if entry is None:
            # The server got this message twice: e.g. we retransmitted and both
            # copies arrived, or an attacker REPLAYED our packet. Either way it was
            # delivered only once (server dedups by seq), so we just note it.
            self._emit("info", seq, f"duplicate ACK for seq={seq} ignored "
                                    "(server got this message twice: retransmission or replay)")
        else:
            self._emit("ack", seq, f"ACK seq={seq} verified (encrypted, aad ACK:{seq})")

    def _retransmit_loop(self):
        """Background thread: every 0.2 s, resend messages whose ACK is overdue."""
        # stop_event.wait(t) sleeps up to t seconds, and returns True early if we're stopping.
        while not self.stop_event.wait(CHECK_INTERVAL):
            now = time.time()
            with self.pending_lock:
                overdue = [seq for seq, e in self.pending.items() if now - e["sent_at"] >= ACK_TIMEOUT]
            # Resend outside the lock (_retransmit takes the lock itself).
            for seq in overdue:
                self._retransmit(seq, "timeout")

    def _connection_lost(self, reason):
        """The server went away: stop, and mark every unacknowledged message failed."""
        self.stop_event.set()
        with self.pending_lock:
            lost = sorted(self.pending)
            self.pending.clear()
        for seq in lost:
            self._emit("failed", seq, f"seq={seq} FAILED: connection lost before ACK")
        self._emit("disconnected", None, reason)
