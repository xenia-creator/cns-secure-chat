"""
common.py - shared code used by the server, the client and the MITM proxy.

Three parts:
  1. Framing      : how we cut a TCP byte stream into whole packets.
  2. Packet format: how one packet is laid out (JSON header + payload bytes).
  3. Crypto       : RSA (to share a secret key) and AES-GCM (to encrypt messages).
"""

import base64
import json
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# The packet types our protocol knows about.
HELLO = "HELLO"                 # server -> client: "here is my public key"
KEY_EXCHANGE = "KEY_EXCHANGE"   # client -> server: "here is our AES key, RSA-encrypted"
MSG = "MSG"                     # client -> server: an encrypted chat message
ACK = "ACK"                     # server -> client: "I got message <seq>" (encrypted)
NACK = "NACK"                   # server -> client: "message <seq> was corrupted, resend"
BYE = "BYE"                     # either side: "I am closing the connection"
PACKET_TYPES = {HELLO, KEY_EXCHANGE, MSG, ACK, NACK, BYE}

# Refuse any packet bigger than this. Without a limit, an attacker could send
# a fake length like 4 GB and make us try to allocate that much memory.
MAX_PACKET_SIZE = 1024 * 1024   # 1 MB

# Separator between the JSON header and the payload bytes.
SEPARATOR = b"|"


# ---------------------------------------------------------------------------
# 1. Framing
# ---------------------------------------------------------------------------
# TCP is a *stream* of bytes, not a series of messages. If we send 100 bytes
# then 50 bytes, the other side might receive 30, then 120. So we put a
# 4 byte length in front of every packet; the receiver reads the length first
# and then reads exactly that many bytes. This is called "length-prefixed framing".

def recv_exact(sock, n):
    """Read exactly n bytes from the socket.
    WHY: sock.recv(n) may return fewer than n bytes, so we loop until we have
    them all. Returns None if the other side closed the connection."""
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:          # empty bytes = the peer closed the connection
            return None
        data += chunk
    return data


def send_packet(sock, data):
    """Send one whole packet: a 4 byte length, then the data.
    WHY: the length prefix lets the receiver know where this packet ends."""
    # struct ">I" = big-endian ("network order") unsigned 4 byte integer.
    length_prefix = struct.pack(">I", len(data))
    # sendall keeps sending until every byte is out (send() might send only part).
    sock.sendall(length_prefix + data)


def recv_packet(sock):
    """Receive one whole packet and return its bytes (without the length).
    WHY: gives the caller exactly one complete packet, never half of one.
    Returns None if the connection closed. Raises ValueError if the length is absurd."""
    length_bytes = recv_exact(sock, 4)
    if length_bytes is None:
        return None
    (length,) = struct.unpack(">I", length_bytes)
    if length == 0 or length > MAX_PACKET_SIZE:
        raise ValueError(f"bad packet length {length}")
    return recv_exact(sock, length)


# ---------------------------------------------------------------------------
# 2. Packet format
# ---------------------------------------------------------------------------
# One packet (after the 4 byte length) looks like:
#
#     {"type": "MSG", "seq": 7, "retry": 0, "nonce": "base64..."} | <payload bytes>
#     \____________________ JSON header ____________________/   \___ ciphertext ___/
#
# retry = 0 for the first send of a message, n for its nth retransmission.
#
# The header is readable JSON so it is easy to debug and to show in the demo.
# The payload is raw bytes (usually ciphertext). We split on the FIRST "|":
# the header never contains "|" (base64 and our type names don't use it),
# while the ciphertext might, which is fine because we only split once.

def b64e(data):
    """Bytes -> base64 text. WHY: JSON can only hold text, not raw bytes."""
    return base64.b64encode(data).decode("ascii")


def b64d(text):
    """Base64 text -> bytes. The reverse of b64e."""
    return base64.b64decode(text.encode("ascii"), validate=True)


def build_packet(ptype, seq=0, nonce=None, payload=b"", retry=0):
    """Build packet bytes from a type, sequence number, nonce and payload.
    WHY: one place that decides the layout, so every sender is consistent."""
    header = {
        "type": ptype,
        "seq": seq,
        "retry": retry,
        "nonce": b64e(nonce) if nonce else "",
    }
    header_bytes = json.dumps(header).encode("utf-8")
    return header_bytes + SEPARATOR + payload


def parse_packet(data):
    """Split packet bytes back into (header dict, nonce bytes, payload bytes).
    WHY: validates everything, so a garbage or malicious packet raises
    ValueError here instead of crashing the server somewhere later."""
    if SEPARATOR not in data:
        raise ValueError("malformed packet: no separator")
    header_bytes, payload = data.split(SEPARATOR, 1)   # split only on the first "|"
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("malformed packet: header is not valid JSON")

    if not isinstance(header, dict):
        raise ValueError("malformed packet: header is not an object")
    if header.get("type") not in PACKET_TYPES:
        raise ValueError(f"malformed packet: unknown type {header.get('type')!r}")
    if not isinstance(header.get("seq"), int) or header["seq"] < 0:
        raise ValueError("malformed packet: bad seq")
    if not isinstance(header.get("retry", 0), int) or header.get("retry", 0) < 0:
        raise ValueError("malformed packet: bad retry")
    header.setdefault("retry", 0)

    try:
        nonce = b64d(header.get("nonce", "")) if header.get("nonce") else b""
    except (ValueError, TypeError):
        raise ValueError("malformed packet: nonce is not valid base64")

    return header, nonce, payload


# ---------------------------------------------------------------------------
# 3. Crypto helpers
# ---------------------------------------------------------------------------
# Hybrid encryption, the same idea TLS (HTTPS) uses:
#   - RSA is "asymmetric": anyone can encrypt with the PUBLIC key, only the
#     owner of the PRIVATE key can decrypt. Slow, but solves "how do we share
#     a secret over an open network". We use it once, to send the AES key.
#   - AES is "symmetric": both sides use the same key. Fast. We use it for
#     every chat message after the handshake.

# ---- RSA -------------------------------------------------------------------

def generate_rsa_keypair():
    """Make a new RSA-2048 private key (the public key is inside it).
    WHY: the server does this once at startup so clients can send it secrets."""
    # 65537 is the standard public exponent; 2048 bits is the modern minimum size.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def public_key_to_bytes(public_key):
    """Turn a public key into PEM bytes so it can be sent over the network.
    WHY: a Python key object can't go over a socket; PEM is the standard text format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_from_bytes(pem_bytes):
    """Turn received PEM bytes back into a public key object. Reverse of the above."""
    return serialization.load_pem_public_key(pem_bytes)


# OAEP is the safe "padding" scheme for RSA encryption. Plain (textbook) RSA is
# deterministic and attackable; OAEP adds randomness so encrypting the same
# key twice gives different ciphertexts. SHA-256 is the hash it uses inside.
_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def rsa_encrypt(public_key, data):
    """Encrypt small data (our 32 byte AES key) with the server's PUBLIC key.
    WHY: only the server, holding the private key, can read the result."""
    return public_key.encrypt(data, _OAEP)


def rsa_decrypt(private_key, ciphertext):
    """Decrypt RSA-OAEP data with the PRIVATE key. Used by the server only."""
    return private_key.decrypt(ciphertext, _OAEP)


# ---- AES-GCM ---------------------------------------------------------------
# AES-GCM is "authenticated encryption": it gives us two things at once:
#   1. Confidentiality: nobody can read the message without the key.
#   2. Integrity: it adds a 16 byte "tag" (like a keyed checksum). If even one
#      bit of the ciphertext is changed, decryption fails with InvalidTag.
# The nonce ("number used once") must be different for every packet sent with
# the same key; reusing one breaks GCM's security. 12 random bytes is the
# standard size and makes a repeat practically impossible.

def generate_aes_key():
    """Make a random 256-bit (32 byte) AES session key.
    WHY: the client creates a fresh one per connection, so every session has its own key."""
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key, plaintext, aad=None):
    """Encrypt bytes with AES-GCM. Returns (nonce, ciphertext_with_tag).
    aad = "associated data": not encrypted, but protected by the tag. We pass
    the packet type and seq here, so an attacker can't change the seq number
    in the readable header without the tag check failing."""
    nonce = os.urandom(12)                       # fresh random 12 byte nonce per packet
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)   # tag is appended to the end
    return nonce, ciphertext


def aes_decrypt(key, nonce, ciphertext, aad=None):
    """Decrypt and verify AES-GCM data. Returns the plaintext bytes.
    Raises InvalidTag if the data (or aad) was tampered with or the key is wrong.
    WHY: the caller catches InvalidTag and answers with a NACK."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def make_aad(ptype, seq, retry=None):
    """Build the associated data from the readable header fields: "TYPE:seq",
    or "TYPE:seq:retry" for MSG packets (e.g. "MSG:3:1").
    WHY: every header field must be inside the aad, so an attacker who edits
    any of them (seq or retry) breaks the tag. Sender and receiver must build
    the exact same aad, so one helper does it."""
    if retry is None:
        return f"{ptype}:{seq}".encode("utf-8")
    return f"{ptype}:{seq}:{retry}".encode("utf-8")


# ---------------------------------------------------------------------------
# Self-test: run `python common.py`
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import socket

    print("=== 1. RSA key exchange ===")
    server_private = generate_rsa_keypair()
    pem = public_key_to_bytes(server_private.public_key())
    print(f"Server public key (PEM, {len(pem)} bytes): {pem[:40]!r}...")
    client_view_of_pub = public_key_from_bytes(pem)          # what the client receives
    session_key = generate_aes_key()
    wrapped = rsa_encrypt(client_view_of_pub, session_key)
    print(f"AES key ({len(session_key)} bytes) RSA-encrypted -> {len(wrapped)} bytes")
    unwrapped = rsa_decrypt(server_private, wrapped)
    assert unwrapped == session_key
    print("Server recovered the same AES key: OK")

    print("\n=== 2. AES-GCM encrypt / decrypt ===")
    message = b"Hello, secure world!"
    aad = make_aad(MSG, 1)
    nonce, ct = aes_encrypt(session_key, message, aad)
    print(f"Plaintext : {message!r}")
    print(f"Nonce     : {nonce.hex()}")
    print(f"Ciphertext: {ct.hex()}  ({len(ct)} bytes = {len(message)} data + 16 tag)")
    assert aes_decrypt(session_key, nonce, ct, aad) == message
    print("Decrypted : OK")

    print("\n=== 3. Tampering is detected ===")
    tampered = bytearray(ct)
    tampered[0] ^= 0x01                         # flip one bit of the ciphertext
    try:
        aes_decrypt(session_key, nonce, bytes(tampered), aad)
        print("ERROR: tampered ciphertext was accepted!")
    except InvalidTag:
        print("Flipped 1 bit of ciphertext -> InvalidTag raised: OK")
    try:
        aes_decrypt(session_key, nonce, ct, make_aad(MSG, 2))   # attacker changed seq 1 -> 2
        print("ERROR: changed seq was accepted!")
    except InvalidTag:
        print("Changed seq in header (aad)  -> InvalidTag raised: OK")

    print("\n=== 4. Packet build / parse + framing over a real socket pair ===")
    a, b = socket.socketpair()                  # two connected sockets, like client & server
    send_packet(a, build_packet(MSG, seq=1, nonce=nonce, payload=ct))
    header, got_nonce, got_payload = parse_packet(recv_packet(b))
    print(f"Received header: {header}")
    assert got_nonce == nonce and got_payload == ct
    print("Decrypted after framing:", aes_decrypt(session_key, got_nonce, got_payload,
                                                 make_aad(header["type"], header["seq"])))
    try:
        parse_packet(b"this is not a packet")
    except ValueError as e:
        print(f"Malformed packet rejected: {e}")
    a.close()
    print("Peer closed -> recv_packet returns:", recv_packet(b))
    b.close()

    print("\nAll self-tests passed.")
