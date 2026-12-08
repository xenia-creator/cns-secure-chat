"""
mitm_proxy.py - a "man in the middle" attacker sitting between clients and the server.

    client_gui.py --port 6060  ->  mitm_proxy (6060)  ->  server.py (5050)

For every client that connects, the proxy opens its own connection to the real
server and copies packets across, in both directions, one thread per direction.
It uses the same length-prefixed framing as everyone else (common.py), so it
works packet by packet: it can show, change, drop or repeat a whole packet.

What the attacker SEES: the readable JSON header (type, seq, retry, nonce) and
the ciphertext bytes. What it does NOT see: any message text, because it never
gets the AES session key (it only sees that key RSA-encrypted).

Three attacks, each hitting the next client -> server MSG packet:
  TAMPER NEXT  flip one bit of the ciphertext (header and framing stay valid)
               -> server: GCM tag fails = TAMPER, sends NACK -> client resends
  DROP NEXT    do not forward the packet at all
               -> client: no ACK within 3 s -> RETRY 1/3 -> resend gets through
  REPLAY LAST  send the last captured MSG to the server again, byte for byte
               -> server: tag is valid but seq already seen = DUP, re-ACKs
               -> client: "duplicate ACK" (the message is NOT shown twice)

Threads: like client_gui.py, the relay threads never touch Tk widgets. They put
events into a queue.Queue and the GUI thread reads it every 50 ms.

Run:  python mitm_proxy.py                    listen on 6060, forward to 127.0.0.1:5050
      python mitm_proxy.py --server-port 5050 --listen-port 6060
Then: python client_gui.py --port 6060 --name alice --connect
"""

import argparse
import queue
import socket
import threading
import time
import tkinter as tk
from tkinter import ttk

from common import (
    HELLO, KEY_EXCHANGE, MSG, ACK, NACK, BYE, SEPARATOR,
    send_packet, recv_packet, parse_packet,
)
from client_gui import (
    WINDOW_BG, PANEL_BG, BLACK, TEXT, MUTED, INPUT_BORDER, HAIRLINE,
    RED, AMBER, BLUE, POLL_MS,
    pick_font_family, apply_style, make_button, enable_button, make_shadow_panel, make_header,
)

LISTEN_PORT = 6060          # clients connect here instead of 5050 (not 6000: X11 on Macs)
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5050
C2S = "C→S"                 # client to server
S2C = "S→C"                 # server to client

# What the attacker can say about each packet type's payload, shown in the detail box.
PAYLOAD_NOTES = {
    HELLO: "server's RSA public key. Public by design: it can only ENCRYPT.",
    KEY_EXCHANGE: "AES session key wrapped with RSA-OAEP. Only the server's private key can unwrap it.",
    MSG: "AES-GCM ciphertext + 16 byte tag. Unreadable without the session key.",
    ACK: "encrypted ACK. The attacker cannot forge one: it has no session key.",
    NACK: "encrypted NACK. The attacker cannot forge one: it has no session key.",
    BYE: "no payload.",
}

# ---------------------------------------------------------------------------
# Shared state between the relay threads and the GUI thread
# ---------------------------------------------------------------------------
# Every access goes through state_lock, because the GUI thread arms attacks
# while relay threads use them up, at the same time.
state_lock = threading.Lock()
armed = {"tamper": False, "drop": False}   # True = hit the next client->server MSG
last_msg = None             # (conn_id, raw packet bytes) of the last captured client MSG
connections = {}            # conn_id -> {"client": socket, "server": socket, "locks": {socket: Lock}}
packet_counter = 0          # numbers every captured packet, for the table

# The mailbox from relay threads to the GUI thread (queue.Queue is thread-safe).
events = queue.Queue()


def flip_one_bit(data):
    """Return the packet with ONE bit of its ciphertext flipped.
    WHY only the ciphertext: the header and the length stay valid, so the
    server parses the packet normally and only the GCM tag check can notice."""
    header_bytes, payload = data.split(SEPARATOR, 1)   # same split as parse_packet
    if not payload:
        return data
    # XOR with 0x01 flips the lowest bit of the first ciphertext byte.
    return header_bytes + SEPARATOR + bytes([payload[0] ^ 0x01]) + payload[1:]


def packet_type(data):
    """The packet's type from its readable header, or "?" if it is not a valid packet."""
    try:
        header, _nonce, _payload = parse_packet(data)
        return header["type"]
    except ValueError:
        return "?"


def take_attack(name):
    """If attack `name` is armed, disarm it and return True (it fires once).
    WHY check-and-clear under one lock: two packets can never both take one attack."""
    with state_lock:
        if armed[name]:
            armed[name] = False
            return True
        return False


def report_packet(conn_id, direction, data, action):
    """Turn one packet into a table event for the GUI.
    The attacker can parse the header (it is plain JSON) but not the payload."""
    global packet_counter
    try:
        header, _nonce, payload = parse_packet(data)
        ptype, seq, retry = header["type"], header["seq"], header["retry"]
        header_text = data.split(SEPARATOR, 1)[0].decode("utf-8")
    except ValueError:
        # Not a valid packet; we still forward it, we just can't label it.
        ptype, seq, retry, payload, header_text = "?", "", "", data, "(not a valid packet)"
    with state_lock:
        packet_counter += 1
        n = packet_counter
    events.put(("packet", {
        "n": n, "time": time.strftime("%H:%M:%S"), "conn": conn_id, "dir": direction,
        "type": ptype, "seq": seq, "retry": retry, "size": len(data), "action": action,
        "header": header_text, "payload": payload,
    }))


def send_to(conn, sock, data):
    """Send one packet on `sock` while holding that socket's lock.
    WHY: the relay thread and REPLAY can both write to the server socket; the
    lock stops the bytes of two packets from mixing and breaking the framing."""
    with conn["locks"][sock]:
        send_packet(sock, data)


def close_connection(conn_id):
    """Close both sockets of one relayed connection (safe to call twice).
    WHY shutdown(): it wakes up the OTHER relay thread blocked in recv(), so both end."""
    with state_lock:
        conn = connections.pop(conn_id, None)
    if conn is None:
        return                              # the other direction already cleaned up
    for sock in (conn["client"], conn["server"]):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
    events.put(("info", f"connection {conn_id} closed"))


def relay(conn_id, conn, src, dst, direction):
    """Copy packets from src to dst until either side closes. One thread per direction.
    Client->server MSG packets are where the attacks happen."""
    global last_msg
    try:
        while True:
            # recv_packet uses the 4 byte length, so we always hold ONE whole packet.
            data = recv_packet(src)
            if data is None:
                break                       # that side closed the connection
            action = "forwarded"
            is_msg = direction == C2S and packet_type(data) == MSG
            if is_msg:
                with state_lock:
                    last_msg = (conn_id, data)   # remember it as captured, for REPLAY
                if take_attack("drop"):
                    action = "DROPPED"
                elif take_attack("tamper"):
                    data = flip_one_bit(data)
                    action = "TAMPERED"
            if action != "DROPPED":
                send_to(conn, dst, data)
            report_packet(conn_id, direction, data, action)
            if is_msg and action != "forwarded":
                events.put(("disarmed",))  # tell the GUI to un-highlight the attack button
    except (OSError, ValueError):
        pass                                # reset connection or bad framing: just end
    finally:
        close_connection(conn_id)


def replay_last():
    """Send the last captured client MSG to the server again, unchanged.
    It decrypts fine (same key, nonce and aad), but the server has already
    seen that seq, so it reports DUP and only re-ACKs. Returns an error text or None."""
    with state_lock:
        captured = last_msg
        conn = connections.get(captured[0]) if captured else None
    if captured is None:
        return "nothing to replay yet: no MSG captured"
    if conn is None:
        return f"cannot replay: connection {captured[0]} is closed"
    try:
        send_to(conn, conn["server"], captured[1])
    except OSError as e:
        return f"replay failed: {e}"
    report_packet(captured[0], C2S, captured[1], "REPLAYED")
    return None


def handle_connection(client_sock, addr, conn_id, server_host, server_port):
    """A client connected to us: open our own connection to the real server
    and start relaying both ways. Runs in its own thread."""
    try:
        server_sock = socket.create_connection((server_host, server_port), timeout=5)
        server_sock.settimeout(None)
    except OSError as e:
        events.put(("error", f"connection {conn_id}: cannot reach server {server_host}:{server_port}: {e}"))
        client_sock.close()
        return
    conn = {"client": client_sock, "server": server_sock,
            "locks": {client_sock: threading.Lock(), server_sock: threading.Lock()}}
    with state_lock:
        connections[conn_id] = conn
    events.put(("info", f"connection {conn_id} from {addr[0]}:{addr[1]}, relaying to the server"))
    # server -> client in a new thread, client -> server in this one.
    threading.Thread(target=relay, args=(conn_id, conn, server_sock, client_sock, S2C), daemon=True).start()
    relay(conn_id, conn, client_sock, server_sock, C2S)


def accept_loop(listen_sock, server_host, server_port):
    """Accept clients forever, one handler thread each (so many clients work at once)."""
    conn_id = 0
    while True:
        try:
            client_sock, addr = listen_sock.accept()
        except OSError:
            return                          # listening socket closed: window was closed
        conn_id += 1                        # only this thread changes it, so no lock needed
        threading.Thread(target=handle_connection,
                         args=(client_sock, addr, conn_id, server_host, server_port), daemon=True).start()


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------

class ProxyApp:
    """The attacker's window: attack buttons, captured packet table, detail box.
    One class because Tkinter callbacks need shared state (widgets, packets)."""

    COLUMNS = (("n", "#", 40), ("time", "TIME", 74), ("conn", "CONN", 50), ("dir", "DIR", 50),
               ("type", "TYPE", 110), ("seq", "SEQ", 44), ("retry", "RETRY", 54),
               ("size", "BYTES", 56), ("action", "ACTION", 96), ("hex", "PAYLOAD (HEX)", 300))

    def __init__(self, root, listen_text, server_text):
        """Build the window and start reading the event queue."""
        self.root = root
        self.font = pick_font_family(root)
        self.packets = {}              # table row id -> packet event (for the detail box)
        self.listen_text, self.server_text = listen_text, server_text
        apply_style(root, self.font)
        self._build_styles()
        self._build_ui()
        self._refresh_buttons()
        self.root.after(POLL_MS, self._poll_queue)

    def _build_styles(self):
        """Styles only the proxy needs: the packet table (on top of apply_style)."""
        f = self.font
        style = ttk.Style(self.root)
        style.configure("Packets.Treeview", background=PANEL_BG, fieldbackground=PANEL_BG,
                        foreground=TEXT, font=(f, 10), rowheight=24, borderwidth=0,
                        bordercolor=PANEL_BG, lightcolor=PANEL_BG, darkcolor=PANEL_BG)
        style.map("Packets.Treeview", background=[("selected", BLACK)], foreground=[("selected", PANEL_BG)])
        style.configure("Packets.Treeview.Heading", font=(f, 9, "bold"), foreground=MUTED,
                        background=PANEL_BG, relief="flat", borderwidth=0,
                        bordercolor=HAIRLINE, lightcolor=PANEL_BG, darkcolor=PANEL_BG, padding=(4, 6))
        style.map("Packets.Treeview.Heading", background=[("active", PANEL_BG)])

    def _build_ui(self):
        """Create all widgets: header, attack buttons, packet table, detail box, footer."""
        f = self.font
        root = self.root
        root.title("MITM Proxy")
        root.configure(bg=WINDOW_BG)
        root.geometry("1120x820")
        root.minsize(900, 640)

        panel = make_shadow_panel(root)
        subtitle = make_header(panel, "MITM PROXY")
        subtitle.configure(text=f"attacker · {self.listen_text} → server {self.server_text}")

        body = ttk.Frame(panel, style="Panel.TFrame", padding=(32, 22, 32, 18))
        body.pack(fill="both", expand=True)

        # --- Attack buttons. Tamper/drop are toggles: black = armed for the next MSG.
        ttk.Label(body, text="ATTACKS", style="Field.TLabel").pack(anchor="w", pady=(0, 6))
        buttons = ttk.Frame(body, style="Panel.TFrame")
        buttons.pack(fill="x")
        for col in range(3):
            buttons.columnconfigure(col, weight=1, uniform="b")
        self.tamper_btn = make_button(buttons, "TAMPER NEXT", "Secondary.TButton", lambda: self.toggle("tamper"))
        self.drop_btn = make_button(buttons, "DROP NEXT", "Secondary.TButton", lambda: self.toggle("drop"))
        self.replay_btn = make_button(buttons, "REPLAY LAST", "Secondary.TButton", self.on_replay)
        for col, btn in enumerate((self.tamper_btn, self.drop_btn, self.replay_btn)):
            btn.master.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 5, 0 if col == 2 else 5))
        ttk.Label(body, text="tamper / drop hit the next client→server MSG · "
                             "replay resends the last captured MSG byte for byte",
                  style="Hint.TLabel").pack(anchor="w", pady=(6, 0))

        # --- Packet table
        ttk.Label(body, text="CAPTURED PACKETS", style="Field.TLabel").pack(anchor="w", pady=(20, 6))
        box = tk.Frame(body, bg=PANEL_BG, highlightthickness=1, highlightbackground=INPUT_BORDER)
        box.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(box, columns=[c[0] for c in self.COLUMNS], show="headings",
                                 style="Packets.Treeview", selectmode="browse")
        for key, title, width in self.COLUMNS:
            self.tree.heading(key, text=title, anchor="w")
            self.tree.column(key, width=width, anchor="w", stretch=(key == "hex"))
        # Row colors by what the attacker did to the packet.
        self.tree.tag_configure("TAMPERED", foreground=RED)
        self.tree.tag_configure("DROPPED", foreground=AMBER)
        self.tree.tag_configure("REPLAYED", foreground=BLUE)
        self.tree.tag_configure("s2c", foreground=MUTED)
        scrollbar = ttk.Scrollbar(box, orient="vertical", command=self.tree.yview,
                                  style="Thin.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        # --- Detail box: everything the attacker sees of the selected packet
        ttk.Label(body, text="SELECTED PACKET (WHAT THE ATTACKER SEES)",
                  style="Field.TLabel").pack(anchor="w", pady=(16, 6))
        self.detail = tk.Text(body, height=8, font=(f, 10), bg=PANEL_BG, fg=TEXT, wrap="char",
                              relief="flat", highlightthickness=1, highlightbackground=INPUT_BORDER,
                              padx=10, pady=8)
        self.detail.pack(fill="x")
        self.detail.tag_configure("label", foreground=MUTED)
        self._show_detail(None)

        # --- Footer
        self.footer = ttk.Label(body, style="Footer.TLabel", anchor="center")
        self.footer.pack(fill="x", pady=(14, 0))
        self.status_text = "waiting for clients"
        self._update_footer()

    # ------------------------------------------------------------------ actions

    def toggle(self, name):
        """TAMPER NEXT / DROP NEXT clicked: arm it, or disarm it if already armed."""
        with state_lock:
            armed[name] = not armed[name]
        self._refresh_buttons()

    def on_replay(self):
        """REPLAY LAST clicked: resend the last captured MSG (see replay_last)."""
        error = replay_last()
        if error:
            self.status_text = error
            self._update_footer()

    def _refresh_buttons(self):
        """Armed attacks are solid black with "· ARMED"; REPLAY is enabled once a MSG exists."""
        with state_lock:
            state = dict(armed)
            have_msg = last_msg is not None
        for name, btn, label in (("tamper", self.tamper_btn, "TAMPER NEXT"), ("drop", self.drop_btn, "DROP NEXT")):
            btn.configure(style="Primary.TButton" if state[name] else "Secondary.TButton",
                          text=f"{label} · ARMED" if state[name] else label)
        enable_button(self.replay_btn, have_msg)

    # ------------------------------------------------------------------ display

    def _add_packet(self, p):
        """Add one captured packet as a table row and keep the newest row in view."""
        hex_preview = p["payload"][:24].hex() + ("…" if len(p["payload"]) > 24 else "")
        tags = (p["action"],) if p["action"] != "forwarded" else (("s2c",) if p["dir"] == S2C else ())
        row = self.tree.insert("", "end", tags=tags, values=(
            p["n"], p["time"], p["conn"], p["dir"], p["type"], p["seq"], p["retry"],
            p["size"], p["action"], hex_preview))
        self.packets[row] = p
        self.tree.see(row)

    def _on_select(self, _event):
        """A table row was clicked: show that packet in the detail box."""
        selected = self.tree.selection()
        self._show_detail(self.packets.get(selected[0]) if selected else None)

    def _show_detail(self, p):
        """Fill the detail box: readable header, full payload hex, and what it means."""
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if p is None:
            self.detail.insert("end", "click a packet to see everything the attacker can see of it", "label")
        else:
            self.detail.insert("end", f"#{p['n']} {p['dir']} conn {p['conn']} · {p['action']} · {p['size']} bytes\n", "label")
            self.detail.insert("end", "header  (plain JSON, readable): ", "label")
            self.detail.insert("end", p["header"] + "\n")
            self.detail.insert("end", "payload (hex): ", "label")
            self.detail.insert("end", (p["payload"].hex() or "(empty)") + "\n")
            note = PAYLOAD_NOTES.get(p["type"], "not a valid packet.")
            self.detail.insert("end", "meaning: ", "label")
            self.detail.insert("end", note)
        self.detail.configure(state="disabled")      # read-only for the user

    def _update_footer(self):
        """Footer: listening address, live connection and packet counts, last status."""
        with state_lock:
            n_conn, n_pkt = len(connections), packet_counter
        self.footer.configure(text=f"{self.listen_text} → {self.server_text} · {n_conn} connection(s) · "
                                   f"{n_pkt} packet(s) · {self.status_text}".upper())

    # ------------------------------------------------------------------ events (GUI thread)

    def _poll_queue(self):
        """Every 50 ms: handle all queued events, then schedule ourselves again.
        WHY: this is the ONLY place relay-thread events reach the widgets."""
        try:
            while True:
                item = events.get_nowait()
                if item[0] == "packet":
                    self._add_packet(item[1])
                    self.status_text = f"last: {item[1]['action'].lower()} {item[1]['type']}"
                elif item[0] in ("info", "error"):
                    self.status_text = item[1]
                    print(f"[proxy] {item[1]}", flush=True)
                # "disarmed" needs nothing extra: _refresh_buttons below redraws.
        except queue.Empty:
            pass
        self._refresh_buttons()
        self._update_footer()
        self.root.after(POLL_MS, self._poll_queue)


def main():
    """Open the listening socket, start accepting in a thread, run the GUI."""
    parser = argparse.ArgumentParser(description="MITM attacker proxy")
    parser.add_argument("--listen-port", type=int, default=LISTEN_PORT, help="port clients connect to")
    parser.add_argument("--server-host", default=SERVER_HOST, help="real server address")
    parser.add_argument("--server-port", type=int, default=SERVER_PORT, help="real server port")
    args = parser.parse_args()

    listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # TCP over IPv4
    listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listen_sock.bind(("127.0.0.1", args.listen_port))
    except OSError as e:
        print(f"cannot listen on 127.0.0.1:{args.listen_port}: {e}")
        return
    listen_sock.listen()
    threading.Thread(target=accept_loop, args=(listen_sock, args.server_host, args.server_port),
                     daemon=True).start()
    print(f"[proxy] listening on 127.0.0.1:{args.listen_port}, "
          f"forwarding to {args.server_host}:{args.server_port}", flush=True)

    root = tk.Tk()
    ProxyApp(root, f"127.0.0.1:{args.listen_port}", f"{args.server_host}:{args.server_port}")

    def on_close():
        """Window closed: stop accepting and cut every relayed connection."""
        listen_sock.close()
        with state_lock:
            ids = list(connections)
        for conn_id in ids:
            close_connection(conn_id)
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()


if __name__ == "__main__":
    main()
