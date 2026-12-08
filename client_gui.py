"""
client_gui.py - Tkinter chat client.

All networking is done by SecureClient (secure_client.py); this file is only
the user interface. Every sent message shows its plaintext, a short ciphertext
hex, and a live status that keeps its recovery path, one color per part:
  PENDING · ✓ ACK · RETRYING 2/3 · RETRY 1/3 → ✓ ACK · NACK → RESENT ✓ · FAILED

Threads (the important part):
  - Tkinter is NOT thread-safe: only the main (GUI) thread may touch widgets.
  - SecureClient calls on_event from its background threads, so on_event only
    puts the event into a queue.Queue (which IS thread-safe).
  - The GUI thread checks that queue every 50 ms with root.after() and updates
    the widgets itself.
  - connect() can block for ~15 s (retries with backoff), so it runs in a
    worker thread; meanwhile the window shows "connecting..." and stays responsive.

Run:  python client_gui.py
      python client_gui.py --name alice --connect          fill in and connect at once
      python client_gui.py --port 6060                     go through the MITM proxy

Demo commands in the message box (same as test_client.py):
  /tamper <text>   first copy has a flipped bit   -> NACK -> resent
  /drop <text>     first copy is "lost"           -> 3 s timeout -> RETRYING 1/3
  /dup <text>      same packet sent twice         -> server shows it once
  /badseq <text>   header seq changed             -> tag fails -> timeout -> resent
"""

import argparse
import queue
import re
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

from secure_client import SecureClient, DEFAULT_PORT, MAX_RETRIES

# ---------------------------------------------------------------------------
# Look: light "Swiss" style. Same monospace font and status colors as the dashboard.
# ---------------------------------------------------------------------------
WINDOW_BG = "#f5f5f5"
PANEL_BG = "#ffffff"
BLACK = "#000000"
TEXT = "#111111"
MUTED = "#6b7280"
INPUT_BG = "#f5f5f5"
INPUT_BORDER = "#d0d0d0"
HAIRLINE = "#e6e6e6"
DISABLED_TEXT = "#b0b0b0"

GREEN = "#3fb950"     # ACK
RED = "#f85149"       # NACK, FAILED, errors
AMBER = "#d29922"     # RETRYING
GRAY = "#7a808a"      # PENDING
BLUE = "#58a6ff"      # connecting / handshake

POLL_MS = 50          # how often the GUI thread reads the event queue
TEST_COMMANDS = {"/tamper": "tamper", "/drop": "drop", "/dup": "dup", "/badseq": "badseq"}


def pick_font_family(root):
    """Return the first monospace font installed: JetBrains Mono, else Menlo, ...
    WHY: Tk silently uses a default font if a family is missing, so we check."""
    installed = set(tkfont.families(root))
    for family in ("JetBrains Mono", "Menlo", "Consolas", "DejaVu Sans Mono", "Courier New"):
        if family in installed:
            return family
    return "TkFixedFont"


def apply_style(root, f):
    """Replace ttk's native look with our own. Shared with mitm_proxy.py.
    WHY "clam": macOS's native theme ignores colors on buttons; clam is a
    plain theme where every color and border can be overridden."""
    style = ttk.Style(root)
    style.theme_use("clam")

    style.configure(".", font=(f, 11), background=PANEL_BG, foreground=TEXT)
    style.configure("Panel.TFrame", background=PANEL_BG)

    style.configure("Title.TLabel", font=(f, 24, "bold"), foreground=BLACK, background=PANEL_BG)
    style.configure("Subtitle.TLabel", font=(f, 11), foreground=MUTED, background=PANEL_BG)
    style.configure("Field.TLabel", font=(f, 9, "bold"), foreground=MUTED, background=PANEL_BG)
    style.configure("Hint.TLabel", font=(f, 9), foreground=MUTED, background=PANEL_BG)
    style.configure("Footer.TLabel", font=(f, 9), foreground=MUTED, background=PANEL_BG)

    # Flat inputs: light gray fill, 1px light border, black border when focused.
    # clam draws borders with three colors (bordercolor, lightcolor, darkcolor);
    # making light/dark equal to the fill removes the 3D bevel.
    style.configure("Flat.TEntry", fieldbackground=INPUT_BG, foreground=TEXT,
                    bordercolor=INPUT_BORDER, lightcolor=INPUT_BG, darkcolor=INPUT_BG,
                    insertcolor=BLACK, padding=(10, 8))
    style.map("Flat.TEntry",
              bordercolor=[("focus", BLACK)],
              lightcolor=[("focus", INPUT_BG)],
              fieldbackground=[("disabled", "#ececec")],
              foreground=[("disabled", MUTED)])

    # Buttons have NO ttk border (clam draws none with relief "flat" anyway).
    # The 1px border is a tk.Frame around each button: see make_button.
    # Primary: solid black, white text. Disabled: white with light gray text.
    style.configure("Primary.TButton", font=(f, 11, "bold"), foreground=PANEL_BG, background=BLACK,
                    bordercolor=BLACK, lightcolor=BLACK, darkcolor=BLACK,
                    relief="flat", borderwidth=0, padding=(18, 10), focusthickness=0)
    style.map("Primary.TButton",
              background=[("disabled", PANEL_BG), ("pressed", "#333333"), ("active", "#222222")],
              bordercolor=[("disabled", PANEL_BG), ("active", "#222222")],
              lightcolor=[("disabled", PANEL_BG), ("active", "#222222")],
              darkcolor=[("disabled", PANEL_BG), ("active", "#222222")],
              foreground=[("disabled", DISABLED_TEXT)])

    # Secondary: white with black text (its frame gives the black outline).
    style.configure("Secondary.TButton", font=(f, 11, "bold"), foreground=BLACK, background=PANEL_BG,
                    bordercolor=PANEL_BG, lightcolor=PANEL_BG, darkcolor=PANEL_BG,
                    relief="flat", borderwidth=0, padding=(18, 10), focusthickness=0)
    style.map("Secondary.TButton",
              background=[("disabled", PANEL_BG), ("active", INPUT_BG)],
              bordercolor=[("disabled", PANEL_BG), ("active", INPUT_BG)],
              lightcolor=[("disabled", PANEL_BG), ("active", INPUT_BG)],
              darkcolor=[("disabled", PANEL_BG), ("active", INPUT_BG)],
              foreground=[("disabled", DISABLED_TEXT)])

    # Thin scrollbar: no arrows, gray thumb on a white trough.
    style.layout("Thin.Vertical.TScrollbar", [
        ("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
            ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
    style.configure("Thin.Vertical.TScrollbar", troughcolor=PANEL_BG, background="#cfcfcf",
                    bordercolor=PANEL_BG, lightcolor="#cfcfcf", darkcolor="#cfcfcf",
                    gripcount=0, arrowsize=6)


def make_button(parent, text, style, command):
    """A ttk button inside a 1px frame; the frame's color IS the border.
    WHY: ttk theme borders are drawn differently per theme/platform; a frame
    with 1px padding gives an exact 1px border we fully control.
    Lay out the returned button with button.master (the frame)."""
    border = tk.Frame(parent, bg=BLACK, padx=1, pady=1)
    button = ttk.Button(border, text=text, style=style, command=command, takefocus=False)
    button.pack(fill="both", expand=True)
    return button


def enable_button(button, enabled):
    """Enable/disable a button and recolor its border frame to match:
    black when enabled, light gray (#d0d0d0) when disabled."""
    button.state(["!disabled"] if enabled else ["disabled"])
    button.master.configure(bg=BLACK if enabled else INPUT_BORDER)


def make_shadow_panel(root):
    """The white panel with a 1px black border and a hard black shadow 6px
    down-right of it. Returns the panel; put the window's content inside it."""
    shadow = tk.Frame(root, bg=BLACK)
    panel = tk.Frame(root, bg=PANEL_BG, highlightthickness=1,
                     highlightbackground=BLACK, highlightcolor=BLACK)
    panel.pack(fill="both", expand=True, padx=(28, 34), pady=(28, 34))

    def place_shadow(event):
        """Keep the shadow exactly 6px down-right of the panel, behind it."""
        shadow.place(x=panel.winfo_x() + 6, y=panel.winfo_y() + 6, width=event.width, height=event.height)
        shadow.lower(panel)

    panel.bind("<Configure>", place_shadow)
    return panel


def make_header(panel, title):
    """Big title, short thick black bar, subtitle, then a full-width hairline.
    Returns the subtitle label so the caller can change its text later."""
    header = ttk.Frame(panel, style="Panel.TFrame", padding=(32, 28, 32, 20))
    header.pack(fill="x")
    ttk.Label(header, text=title, style="Title.TLabel").pack(anchor="w")
    tk.Frame(header, bg=BLACK, width=44, height=5).pack(anchor="w", pady=(12, 14))
    subtitle = ttk.Label(header, style="Subtitle.TLabel")
    subtitle.pack(anchor="w")
    tk.Frame(panel, bg=HAIRLINE, height=1).pack(fill="x")
    return subtitle


class ChatApp:
    """The whole window. One class because Tkinter callbacks need shared state
    (widgets, the current SecureClient, the message rows)."""

    def __init__(self, root, host, port, name):
        """Build the window and start reading the event queue."""
        self.root = root
        self.font = pick_font_family(root)
        self.client = None             # the current SecureClient (None when not connected)
        self.state = "idle"            # idle | connecting | connected | disconnected
        # Thread-safe mailbox: background threads put events in, the GUI thread takes them out.
        self.events = queue.Queue()
        # seq -> {"status": Frame, "hex": Label, "nacked": bool, "timeout_retry": int, "final": bool}
        self.rows = {}
        self.wrap_labels = []          # message labels that must re-wrap when the window resizes

        self.host_var = tk.StringVar(value=host)
        self.port_var = tk.StringVar(value=str(port))
        self.name_var = tk.StringVar(value=name)
        self.name_var.trace_add("write", lambda *_: self._update_subtitle())

        apply_style(root, self.font)
        self._build_ui()
        self._set_state("idle")
        self.root.after(POLL_MS, self._poll_queue)

    # ------------------------------------------------------------------ layout

    def _build_ui(self):
        """Create all widgets: shadowed panel, header, connection form, messages, footer."""
        f = self.font
        root = self.root
        root.title("Secure Chat")
        root.configure(bg=WINDOW_BG)
        root.geometry("620x820")
        root.minsize(520, 640)

        self.panel = make_shadow_panel(root)
        self.subtitle = make_header(self.panel, "SECURE CHAT")
        self._update_subtitle()

        body = ttk.Frame(self.panel, style="Panel.TFrame", padding=(32, 22, 32, 18))
        body.pack(fill="both", expand=True)

        # --- Connection row: HOST / PORT / NAME labels above flat inputs
        conn = ttk.Frame(body, style="Panel.TFrame")
        conn.pack(fill="x")
        conn.columnconfigure(0, weight=3)
        conn.columnconfigure(1, weight=1)
        conn.columnconfigure(2, weight=2)
        self.conn_entries = []
        for col, (label, var) in enumerate([("HOST", self.host_var), ("PORT", self.port_var),
                                            ("NAME", self.name_var)]):
            ttk.Label(conn, text=label, style="Field.TLabel").grid(
                row=0, column=col, sticky="w", padx=(0 if col == 0 else 10, 0), pady=(0, 6))
            entry = ttk.Entry(conn, textvariable=var, style="Flat.TEntry", font=(f, 12), width=6)
            entry.grid(row=1, column=col, sticky="ew", padx=(0 if col == 0 else 10, 0))
            entry.bind("<Return>", lambda e: self.on_connect())
            self.conn_entries.append(entry)

        buttons = ttk.Frame(body, style="Panel.TFrame")
        buttons.pack(fill="x", pady=(14, 0))
        buttons.columnconfigure(0, weight=1, uniform="b")
        buttons.columnconfigure(1, weight=1, uniform="b")
        self.connect_btn = make_button(buttons, "CONNECT", "Primary.TButton", self.on_connect)
        self.connect_btn.master.grid(row=0, column=0, sticky="ew", padx=(0, 5))
        self.disconnect_btn = make_button(buttons, "DISCONNECT", "Secondary.TButton", self.on_disconnect)
        self.disconnect_btn.master.grid(row=0, column=1, sticky="ew", padx=(5, 0))

        # --- Message list: a Canvas that scrolls a Frame of message rows.
        # (Tk has no scrollable frame widget; this Canvas + inner Frame is the standard way.)
        ttk.Label(body, text="MESSAGES", style="Field.TLabel").pack(anchor="w", pady=(22, 6))
        box = tk.Frame(body, bg=PANEL_BG, highlightthickness=1, highlightbackground=INPUT_BORDER)
        box.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(box, bg=PANEL_BG, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(box, orient="vertical", command=self.canvas.yview,
                                  style="Thin.Vertical.TScrollbar")
        self.canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.msg_frame = tk.Frame(self.canvas, bg=PANEL_BG)
        self.msg_window = self.canvas.create_window(0, 0, window=self.msg_frame, anchor="nw")
        self.msg_frame.bind("<Configure>",
                            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

        # --- Input row: message entry + SEND
        send_row = ttk.Frame(body, style="Panel.TFrame")
        send_row.pack(fill="x", pady=(12, 0))
        self.msg_entry = ttk.Entry(send_row, style="Flat.TEntry", font=(f, 12))
        self.msg_entry.pack(side="left", fill="x", expand=True)
        self.msg_entry.bind("<Return>", lambda e: self.on_send())
        self.send_btn = make_button(send_row, "SEND", "Primary.TButton", self.on_send)
        self.send_btn.master.pack(side="left", padx=(10, 0))
        ttk.Label(body, text="demo: /tamper /drop /dup /badseq <text>",
                  style="Hint.TLabel").pack(anchor="w", pady=(6, 0))

        # --- Dashed divider, then footer
        self.divider = tk.Canvas(body, height=2, bg=PANEL_BG, highlightthickness=0, bd=0)
        self.divider.pack(fill="x", pady=(16, 12))
        self.divider.bind("<Configure>", self._draw_divider)
        self.footer = ttk.Label(body, style="Footer.TLabel", anchor="center")
        self.footer.pack(fill="x")

    def _draw_divider(self, event):
        """Redraw the dashed line at the current width (Tk has no dashed border)."""
        self.divider.delete("all")
        self.divider.create_line(0, 1, event.width, 1, fill="#c8c8c8", dash=(4, 3))

    def _on_canvas_resize(self, event):
        """Make the message rows as wide as the list, and re-wrap long messages."""
        self.canvas.itemconfigure(self.msg_window, width=event.width)
        for label in self.wrap_labels:
            label.configure(wraplength=max(event.width - 190, 120))

    def _on_mousewheel(self, event):
        """Scroll the message list with the mouse wheel / trackpad."""
        step = -event.delta if sys.platform == "darwin" else -event.delta // 120
        self.canvas.yview_scroll(step, "units")

    def _update_subtitle(self):
        """Subtitle follows the NAME field: "client · alice"."""
        name = self.name_var.get().strip() or "—"
        self.subtitle.configure(text=f"client · {name}")

    def _set_state(self, state, detail=""):
        """Enable/disable widgets and update the footer for the connection state.
        WHY: the user can only do what makes sense right now (e.g. no SEND while offline)."""
        self.state = state
        offline = state in ("idle", "disconnected")
        for entry in self.conn_entries:
            entry.state(["!disabled"] if offline else ["disabled"])
        enable_button(self.connect_btn, offline)
        self.connect_btn.configure(text="CONNECTING..." if state == "connecting" else "CONNECT")
        enable_button(self.disconnect_btn, state == "connected")
        enable_button(self.send_btn, state == "connected")
        self.msg_entry.state(["!disabled"] if state == "connected" else ["disabled"])
        status = {"idle": "not connected", "connecting": "connecting...",
                  "connected": f"connected {detail}", "disconnected": "disconnected"}[state]
        self.footer.configure(text=f"AES-256-GCM · RSA-2048 · {status}".upper())
        if state == "connected":
            self.msg_entry.focus_set()

    # ------------------------------------------------------------------ message list

    def _scroll_to_bottom(self):
        """Newest message is at the bottom, like any chat; keep it in view."""
        self.canvas.update_idletasks()
        self.canvas.yview_moveto(1.0)

    def _add_info_line(self, text, color=MUTED):
        """A quiet one-line note in the list (connect steps, errors, disconnects)."""
        tk.Label(self.msg_frame, text=f"— {text}", font=(self.font, 10), fg=color, bg=PANEL_BG,
                 anchor="w", justify="left", wraplength=max(self.canvas.winfo_width() - 40, 200)
                 ).pack(fill="x", padx=14, pady=(8, 4))
        self._scroll_to_bottom()

    def _add_message_row(self, seq, text, test_mode):
        """One sent message: plaintext, muted hex line below, status on the right."""
        row = tk.Frame(self.msg_frame, bg=PANEL_BG)
        row.pack(fill="x", padx=14, pady=(10, 0))
        row.columnconfigure(0, weight=1)
        msg = tk.Label(row, text=text, font=(self.font, 12), fg=TEXT, bg=PANEL_BG,
                       anchor="w", justify="left", wraplength=max(self.canvas.winfo_width() - 190, 120))
        msg.grid(row=0, column=0, sticky="w")
        self.wrap_labels.append(msg)
        note = f" · test: {test_mode}" if test_mode else ""
        hex_label = tk.Label(row, text=f"seq {seq}{note}", font=(self.font, 9), fg=MUTED,
                             bg=PANEL_BG, anchor="w")
        hex_label.grid(row=1, column=0, sticky="w", pady=(2, 0))
        # The status is a small frame of colored labels, one per part ("NACK", "→", "RESENT ✓").
        status = tk.Frame(row, bg=PANEL_BG)
        status.grid(row=0, column=1, rowspan=2, sticky="ne", padx=(12, 0))
        tk.Frame(self.msg_frame, bg=HAIRLINE, height=1).pack(fill="x", padx=14, pady=(10, 0))
        self.rows[seq] = {"status": status, "hex": hex_label, "note": note,
                          "nacked": False, "timeout_retry": 0, "final": False}
        self._render_status(seq)
        self._scroll_to_bottom()

    def _render_status(self, seq, result=None):
        """Redraw one message's status from what happened to it so far.
        result: None (still waiting), "ack" or "failed" (final, never changes again).
        WHY keep the path: "RETRY 1/3 → ✓ ACK" or "NACK → RESENT ✓" stays on screen,
        so the recovery is visible even when it took only milliseconds."""
        row = self.rows.get(seq)
        if row is None or row["final"]:
            return
        if result == "failed":
            parts = [("FAILED", RED)]                     # FAILED stands alone
        else:
            parts = []
            if row["nacked"]:
                parts.append(("NACK", RED))
            n = row["timeout_retry"]
            if n:
                word = "RETRY" if result == "ack" else "RETRYING"
                parts.append((f"{word} {n}/{MAX_RETRIES}", AMBER))
            if result == "ack":
                parts.append(("RESENT ✓" if row["nacked"] else "✓ ACK", GREEN))
            elif row["nacked"] and not n:
                parts.append(("RESENT", GRAY))           # resent after NACK, waiting for its ACK
            if not parts:
                parts = [("PENDING", GRAY)]
        row["final"] = result is not None

        status = row["status"]
        for child in status.winfo_children():
            child.destroy()
        for i, (text, color) in enumerate(parts):
            if i:
                tk.Label(status, text="→", font=(self.font, 10), fg=MUTED, bg=PANEL_BG).pack(side="left", padx=4)
            tk.Label(status, text=text, font=(self.font, 10, "bold"), fg=color, bg=PANEL_BG).pack(side="left")

    # ------------------------------------------------------------------ user actions

    def on_connect(self):
        """CONNECT clicked: check the fields, then connect in a worker thread.
        WHY a thread: connect() can block ~15 s (retries); the GUI must not freeze."""
        if self.state not in ("idle", "disconnected"):
            return
        host = self.host_var.get().strip()
        name = self.name_var.get().strip()
        try:
            port = int(self.port_var.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            self._add_info_line("port must be a number from 1 to 65535", RED)
            return
        if not host:
            self._add_info_line("host is empty", RED)
            return
        # The name goes in front of every message as "<name>: ", so no ":" allowed.
        if not name or len(name) > 24 or ":" in name:
            self._add_info_line("name: 1-24 characters, no ':'", RED)
            return

        client = SecureClient(host, port, on_event=lambda k, s, t: self.events.put(("client", client, k, s, t)))
        self.client = client
        self._set_state("connecting")
        self._add_info_line(f"connecting to {host}:{port} ...", BLUE)
        threading.Thread(target=self._connect_worker, args=(client,), daemon=True).start()

    def _connect_worker(self, client):
        """Runs in the worker thread: the blocking connect + handshake.
        It never touches widgets; it only reports the result through the queue."""
        try:
            client.connect()
            self.events.put(("connected", client))
        except ConnectionError as e:
            self.events.put(("connect_failed", client, str(e)))

    def on_send(self):
        """SEND clicked / Enter pressed: send "<name>: <text>" (or a demo command)."""
        if self.state != "connected":
            return
        line = self.msg_entry.get().strip()
        if not line:
            return
        test_mode = None
        if line.startswith("/"):
            cmd, _, rest = line.partition(" ")
            if cmd not in TEST_COMMANDS:
                self._add_info_line(f"unknown command {cmd} (try /tamper /drop /dup /badseq)", RED)
                return
            test_mode = TEST_COMMANDS[cmd]
            line = rest.strip() or f"test message ({test_mode})"
        text = f"{self.name_var.get().strip()}: {line}"   # the name travels INSIDE the encryption
        try:
            seq = self.client.send(text, test_mode=test_mode)
        except (ConnectionError, OSError) as e:
            self._add_info_line(f"send failed: {e}", RED)
            return
        self.msg_entry.delete(0, "end")
        self._add_message_row(seq, text, test_mode)

    def on_disconnect(self):
        """DISCONNECT clicked: say BYE and close. Unacknowledged messages become FAILED."""
        if self.client is None:
            return
        client, self.client = self.client, None   # forget it first: its late events are ignored
        client.close()
        self._fail_open_rows("closed before ACK")
        self._add_info_line("disconnected")
        self._set_state("disconnected")

    def on_close(self):
        """Window closed: disconnect cleanly first, so the server sees a BYE."""
        if self.client is not None:
            self.client.close()
        self.root.destroy()

    def _fail_open_rows(self, reason):
        """Mark every message still waiting for an ACK as FAILED."""
        for seq, row in self.rows.items():
            if not row["final"]:
                self._render_status(seq, "failed")
                row["hex"].configure(text=row["hex"].cget("text") + f" · {reason}")

    # ------------------------------------------------------------------ events (GUI thread)

    def _poll_queue(self):
        """Every 50 ms: handle all queued events, then schedule ourselves again.
        WHY: this is the ONLY place where background events reach the widgets,
        so all widget changes happen on the GUI thread."""
        try:
            while True:
                item = self.events.get_nowait()
                self._handle_item(item)
        except queue.Empty:
            pass
        self.root.after(POLL_MS, self._poll_queue)

    def _handle_item(self, item):
        """Dispatch one queue item. Items from an old SecureClient are ignored."""
        if item[1] is not self.client:
            return       # e.g. a late event from a client we already disconnected
        if item[0] == "connected":
            self._set_state("connected", f"{self.client.host}:{self.client.port}")
        elif item[0] == "connect_failed":
            self.client = None
            self._add_info_line(f"could not connect: {item[2]}", RED)
            self._set_state("idle")
        elif item[0] == "client":
            _, _, kind, seq, text = item
            self._handle_client_event(kind, seq, text)

    def _handle_client_event(self, kind, seq, text):
        """Turn a SecureClient event into a status change or an info line."""
        row = self.rows.get(seq)
        if kind == "sent" and row:
            # SecureClient reports "..., ciphertext 35aca88a3c310868..." (first 8 bytes).
            m = re.search(r"ciphertext ([0-9a-f]+)", text)
            if m:
                row["hex"].configure(text=f"seq {seq} · ct {m.group(1)}…{row['note']}")
            elif "lost" in text:
                row["hex"].configure(text=f"seq {seq} · dropped before sending{row['note']}")
        elif kind == "ack" and row:
            self._render_status(seq, "ack")
        elif kind == "nack" and row:
            row["nacked"] = True
            self._render_status(seq)
        elif kind == "retransmit" and row:
            # NACK resends are already shown by "NACK → RESENT"; only timeouts count as RETRY.
            m = re.search(r"retry (\d+)/", text)
            if m and not text.startswith("NACK"):
                row["timeout_retry"] = int(m.group(1))
                self._render_status(seq)
        elif kind == "failed" and row:
            self._render_status(seq, "failed")
        elif kind == "info" and seq is not None and row:
            # Only "duplicate ACK": the server received this message twice (a late
            # retransmission, or a REPLAY by the MITM proxy). Mark the row and say so.
            if "dup ack" not in row["hex"].cget("text"):
                row["hex"].configure(text=row["hex"].cget("text") + " · dup ack")
            self._add_info_line(text, AMBER)
        elif kind == "info":
            self._add_info_line(text)
        elif kind == "error":
            self._add_info_line(text, RED)
        elif kind == "disconnected":
            self._add_info_line(f"disconnected: {text}", RED)
            self._set_state("disconnected")


def main():
    """Parse options, build the window, run the Tk main loop."""
    parser = argparse.ArgumentParser(description="Secure chat GUI client")
    parser.add_argument("--host", default="127.0.0.1", help="server address")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="server port (6060 = via MITM)")
    parser.add_argument("--name", default="", help="your display name")
    parser.add_argument("--connect", action="store_true", help="connect right after start")
    args = parser.parse_args()

    root = tk.Tk()
    app = ChatApp(root, args.host, args.port, args.name)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    if args.connect:
        root.after(200, app.on_connect)
    root.mainloop()


if __name__ == "__main__":
    main()
