#!/usr/bin/env python3
"""
SafeGate app - the point-and-click installer and manager.

Double-click it (no terminal needed):
  * First run  -> a short wizard: welcome, choose a password, choose how strict
                  to be, install, done.
  * Afterwards -> a dashboard: status, open the control panel, update the
                  block-list, uninstall.

Run with arguments (for example `SafeGate.exe run`) it behaves like the
command-line program in safegate.py. The background service uses that mode.
"""

import ctypes
import json
import os
import queue
import sys
import threading
import urllib.request
import webbrowser

import safegate as sg

# --- look & feel (matches safegatedigital.com) ------------------------------
NIGHT, INDIGO = "#0B1230", "#1B2A63"
GOLD, GOLD_HOVER = "#F2B544", "#E0A02C"
BG, CARD, LINE = "#F4F5F2", "#FFFFFF", "#D5D8DE"
INK, MUTED = "#151B3B", "#525A7A"
OK, WARN, BAD = "#1E7F55", "#9A6410", "#B3392C"
SITE = "safegatedigital.com"


def font(size, bold=False):
    return ("Segoe UI", size, "bold") if bold else ("Segoe UI", size)


# --- Windows helpers ---------------------------------------------------------
def relaunch_as_admin():
    """Show the Windows 'Do you want to allow this app...' prompt and restart."""
    exe = sys.executable
    params = "" if sg.FROZEN else f'"{os.path.abspath(__file__)}"'
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32


def make_dpi_aware():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


# --- the app -------------------------------------------------------------------
def run_gui():
    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk

    if sg.SYSTEM == "Windows":
        make_dpi_aware()
        if not sg.is_admin():
            if relaunch_as_admin():
                return
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("SafeGate",
                                 "SafeGate needs administrator permission to protect this computer.\n"
                                 "Please open it again and choose Yes.")
            return

    class App:
        STEPS = 4          # welcome, password, strictness, install

        def __init__(self, root):
            self.root = root
            self.q = queue.Queue()
            self.poll_job = None
            self.password = ""
            self.level = tk.StringVar(value="strict")
            self.ack = tk.BooleanVar(value=False)
            self.covered, self.other = sg.detect_browsers()

            root.title("SafeGate")
            root.geometry("540x720")
            root.minsize(520, 700)
            root.configure(bg=BG)

            header = tk.Frame(root, bg=NIGHT, height=92)
            header.pack(fill="x")
            header.pack_propagate(False)
            logo = tk.Canvas(header, width=44, height=52, bg=NIGHT, highlightthickness=0)
            logo.pack(side="left", padx=(26, 12), pady=18)
            logo.create_arc(4, 4, 40, 40, start=0, extent=180, style="arc", outline=GOLD, width=3)
            logo.create_line(4, 22, 4, 48, fill=GOLD, width=3)
            logo.create_line(40, 22, 40, 48, fill=GOLD, width=3)
            for x in (14, 22, 30):
                logo.create_line(x, 14 if x == 22 else 20, x, 48, fill=GOLD, width=2)
            logo.create_line(4, 48, 40, 48, fill=GOLD, width=3)
            titles = tk.Frame(header, bg=NIGHT)
            titles.pack(side="left", pady=18)
            tk.Label(titles, text="SafeGate", fg="white", bg=NIGHT, font=font(21, True)).pack(anchor="w")
            tk.Label(titles, text="Keep watch at the gate", fg="#AEB9D6", bg=NIGHT,
                     font=font(10)).pack(anchor="w")

            self.body = tk.Frame(root, bg=BG)
            self.body.pack(fill="both", expand=True, padx=28, pady=(20, 22))
            self.drain()
            self.show_dashboard() if sg.is_installed() else self.show_welcome()

        # ---- small widgets ----------------------------------------------------
        def clear(self):
            if self.poll_job:
                self.root.after_cancel(self.poll_job)
                self.poll_job = None
            for w in self.body.winfo_children():
                w.destroy()

        def label(self, parent, text, size=10, bold=False, color=MUTED, **kw):
            return tk.Label(parent, text=text, font=font(size, bold), fg=color, bg=kw.pop("bg", BG),
                            anchor="w", justify="left", wraplength=kw.pop("wrap", 470), **kw)

        def button(self, parent, text, command, primary=False):
            b = tk.Button(parent, text=text, command=command, cursor="hand2", relief="flat",
                          font=font(11, True), padx=18, pady=10, bd=0,
                          bg=GOLD if primary else CARD, fg=NIGHT if primary else INK,
                          activebackground=GOLD_HOVER if primary else LINE, activeforeground=NIGHT,
                          highlightthickness=0 if primary else 1, highlightbackground=LINE)
            return b

        def entry(self, parent, caption):
            self.label(parent, caption, 10, True, INK).pack(fill="x", pady=(10, 3))
            e = tk.Entry(parent, show="*", font=font(12), relief="flat", bg=CARD, fg=INK,
                         highlightthickness=1, highlightbackground=LINE, highlightcolor=INDIGO,
                         insertbackground=INK)
            e.pack(fill="x", ipady=8)
            return e

        def step_label(self, n):
            self.label(self.body, f"Step {n} of {self.STEPS}", 9, True, MUTED).pack(fill="x")

        def nav(self, back=None, next_text="Next", next_cmd=None):
            """Back / Next buttons pinned to the bottom of the page."""
            row = tk.Frame(self.body, bg=BG)
            row.pack(side="bottom", fill="x", pady=(12, 0))
            if back:
                self.button(row, "Back", back).pack(side="left")
            self.next_btn = self.button(row, next_text, next_cmd, primary=True)
            self.next_btn.pack(side="right")
            return row

        # ---- step 1: welcome ----------------------------------------------------
        def show_welcome(self):
            self.clear()
            b = self.body
            self.step_label(1)
            self.label(b, "Let's guard the gate", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "SafeGate protects this computer in three ways. Setup takes about a minute.",
                       11).pack(fill="x", pady=(0, 14))
            for head, text in (
                ("Blocks adult websites",
                 "In every browser and app, from the moment Windows starts."),
                ("Locks its settings with a password",
                 "It works best when someone you trust, like a friend, pastor or spouse, chooses it."),
                ("Can hide every image",
                 "Strict mode removes images from Chrome, Edge and Brave, so nothing visual loads."),
            ):
                row = tk.Frame(b, bg=BG)
                row.pack(fill="x", pady=7)
                tk.Label(row, text="✓", fg=OK, bg=BG, font=font(15, True), width=2,
                         anchor="n").pack(side="left", anchor="n")
                col = tk.Frame(row, bg=BG)
                col.pack(side="left", fill="x")
                self.label(col, head, 11, True, INK, wrap=430).pack(fill="x")
                self.label(col, text, 10, False, MUTED, wrap=430).pack(fill="x")
            self.label(b, "Free and open source. No account, no subscription.", 10).pack(fill="x", pady=(14, 0))
            self.nav(next_text="Get started", next_cmd=self.show_password)

        # ---- step 2: password -----------------------------------------------------
        def show_password(self):
            self.clear()
            b = self.body
            self.step_label(2)
            self.label(b, "Choose a password", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "This password protects SafeGate's settings. It works best if a person you "
                          "trust types it in and keeps it, so you can't undo your own protection in "
                          "a weak moment.", 11).pack(fill="x")
            self.pw1 = self.entry(b, "Password (8 or more characters)")
            self.pw2 = self.entry(b, "Type it again")
            self.pw1.insert(0, self.password)
            self.pw2.insert(0, self.password)
            self.show_var = tk.BooleanVar(value=False)
            tk.Checkbutton(b, text="Show password", variable=self.show_var, bg=BG, fg=MUTED,
                           activebackground=BG, font=font(9), command=self.toggle_show
                           ).pack(anchor="w", pady=(8, 0))
            self.err = self.label(b, "", 10, False, BAD)
            self.err.pack(fill="x", pady=(6, 0))
            self.pw1.focus_set()
            self.nav(back=self.show_welcome, next_cmd=self.password_next)
            self.root.bind("<Return>", lambda e: self.password_next())

        def toggle_show(self):
            ch = "" if self.show_var.get() else "*"
            self.pw1.config(show=ch)
            self.pw2.config(show=ch)

        def password_next(self):
            p1, p2 = self.pw1.get(), self.pw2.get()
            if len(p1) < 8:
                return self.err.config(text="Please use at least 8 characters.")
            if p1 != p2:
                return self.err.config(text="The two passwords don't match.")
            self.root.unbind("<Return>")
            self.password = p1
            self.show_level()

        # ---- step 3: strictness ---------------------------------------------------
        def option(self, parent, value, title, desc, extra=None):
            frame = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=LINE)
            frame.pack(fill="x", pady=5)
            inner = tk.Frame(frame, bg=CARD)
            inner.pack(fill="x", padx=12, pady=10)
            tk.Radiobutton(inner, text=title, variable=self.level, value=value, bg=CARD, fg=INK,
                           activebackground=CARD, selectcolor=CARD, font=font(11, True),
                           anchor="w", cursor="hand2", highlightthickness=0, bd=0).pack(fill="x")
            d = self.label(inner, desc, 10, False, MUTED, bg=CARD, wrap=440)
            d.pack(fill="x", padx=(24, 0))
            d.bind("<Button-1>", lambda e: self.level.set(value))
            if extra:
                self.label(inner, extra, 9, False, WARN, bg=CARD, wrap=440).pack(fill="x", padx=(24, 0), pady=(4, 0))

        def show_level(self):
            self.clear()
            b = self.body
            self.step_label(3)
            self.label(b, "How strict should it be?", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "You can change this later from the control panel (it asks for your password).",
                       11).pack(fill="x", pady=(0, 8))

            extra = None
            if sg.images_supported():
                if self.covered:
                    extra = "Found on this computer: " + ", ".join(self.covered) + "."
                if self.other:
                    msg = (", ".join(self.other) + " can't be image-filtered. For strict protection, "
                           "uninstall it and use Chrome or Edge.")
                    extra = (extra + "\n" if extra else "") + msg
            self.option(b, "strict", "Strict: block adult sites and all images",
                        "Every image disappears from Chrome, Edge and Brave. Websites look plain, "
                        "but nothing visual loads. Sites on your allowed list can still show images.",
                        extra if sg.images_supported() else None)
            self.option(b, "standard", "Standard: block adult sites",
                        "Blocks adult websites and turns on SafeSearch. Images on other sites "
                        "load normally.")
            if not sg.images_supported():
                self.level.set("standard")

            tk.Checkbutton(b, variable=self.ack, bg=BG, activebackground=BG, anchor="w", justify="left",
                           wraplength=440, fg=MUTED, font=font(9),
                           text="I understand that no filter is perfect, and that anyone with "
                                "administrator access to this computer can remove SafeGate."
                           ).pack(anchor="w", pady=(12, 0))
            self.err = self.label(b, "", 10, False, BAD)
            self.err.pack(fill="x", pady=(6, 0))
            self.nav(back=self.show_password, next_text="Install SafeGate", next_cmd=self.start_install)

        # ---- step 4: install --------------------------------------------------------
        def start_install(self):
            if not self.ack.get():
                return self.err.config(text="Please tick the box to continue.")
            self.clear()
            b = self.body
            self.step_label(4)
            self.label(b, "Installing SafeGate", 20, True, INK).pack(fill="x", pady=(4, 6))
            self.label(b, "Please keep this window open. This can take a minute while the block-list "
                          "downloads.", 11).pack(fill="x")
            self.progress = ttk.Progressbar(b, mode="indeterminate")
            self.progress.pack(fill="x", pady=(22, 8))
            self.progress.start(12)
            self.status = self.label(b, "Starting...", 10, False, MUTED)
            self.status.pack(fill="x")

            strict = self.level.get() == "strict"
            pw = self.password

            def work():
                try:
                    ok = sg.install_everything(pw, log=lambda m: self.q.put(("log", m)),
                                               block_images=strict)
                    self.q.put(("done", (ok, strict)))
                except Exception as e:                   # undo a half-finished install
                    try:
                        sg.uninstall_everything(log=lambda m: None)
                    except Exception:
                        pass
                    msg = str(e) if isinstance(e, sg.SafeGateError) else f"Unexpected problem: {e}"
                    self.q.put(("error", msg))

            threading.Thread(target=work, daemon=True).start()

        def drain(self):
            """Runs on the main thread: handles messages sent by background threads."""
            try:
                while True:
                    kind, val = self.q.get_nowait()
                    if kind == "log":
                        if hasattr(self, "status") and self.status.winfo_exists():
                            self.status.config(text=val.strip())
                    elif kind == "done":
                        self.show_done(*val)
                    elif kind == "error":
                        messagebox.showerror("Couldn't install SafeGate", val)
                        self.show_level()
                    elif kind == "call":
                        val()
            except queue.Empty:
                pass
            self.root.after(100, self.drain)

        # ---- done ---------------------------------------------------------------------
        def show_done(self, ok, strict):
            self.clear()
            b = self.body
            if ok:
                self.label(b, "SafeGate is on", 22, True, OK).pack(fill="x", pady=(8, 4))
                self.label(b, "This computer is now protected, and SafeGate will start by itself "
                              "whenever Windows does.", 11).pack(fill="x", pady=(0, 14))
            else:
                self.label(b, "Almost there", 22, True, WARN).pack(fill="x", pady=(8, 4))
                self.label(b, "SafeGate is installed but hasn't answered yet. Give it a minute, or "
                              "restart the computer.", 11).pack(fill="x", pady=(0, 14))
            steps = []
            if strict and sg.images_supported():
                steps.append(("Restart your web browser.",
                              "Close every Chrome, Edge and Brave window and open it again so image "
                              "blocking starts. The browser will say it is \"managed by your "
                              "organization\". That is SafeGate."))
            steps.append(("Share the password with someone you trust.",
                          "Or write it down and keep it somewhere you won't look."))
            steps.append(("Use the SafeGate Panel on your desktop.",
                          "Pause the filter, allow a site or see blocked attempts. It asks for your "
                          "password."))
            for head, text in steps:
                row = tk.Frame(b, bg=BG)
                row.pack(fill="x", pady=6)
                tk.Label(row, text="•", fg=GOLD_HOVER, bg=BG, font=font(16, True), width=2,
                         anchor="n").pack(side="left", anchor="n")
                col = tk.Frame(row, bg=BG)
                col.pack(side="left", fill="x")
                self.label(col, head, 11, True, INK, wrap=430).pack(fill="x")
                self.label(col, text, 10, False, MUTED, wrap=430).pack(fill="x")
            row = tk.Frame(b, bg=BG)
            row.pack(side="bottom", fill="x", pady=(12, 0))
            self.button(row, "Open control panel", self.open_panel, primary=True).pack(side="right")
            self.button(row, "Finish", self.show_dashboard).pack(side="right", padx=(0, 10))

        # ---- dashboard -----------------------------------------------------------------
        def show_dashboard(self):
            self.clear()
            b = self.body
            card = tk.Frame(b, bg=CARD, highlightthickness=1, highlightbackground=LINE)
            card.pack(fill="x")
            inner = tk.Frame(card, bg=CARD)
            inner.pack(fill="x", padx=18, pady=16)
            self.label(inner, "Protection", 10, True, MUTED, bg=CARD).pack(fill="x")
            self.state_lbl = self.label(inner, "Checking...", 22, True, MUTED, bg=CARD)
            self.state_lbl.pack(fill="x")
            self.detail_lbl = self.label(inner, "", 10, False, MUTED, bg=CARD)
            self.detail_lbl.pack(fill="x", pady=(2, 0))
            self.images_lbl = self.label(inner, "", 10, True, INK, bg=CARD)
            self.images_lbl.pack(fill="x", pady=(8, 0))

            self.label(b, "Everyday changes (pausing, allowing a site, turning image blocking on or off, "
                          "seeing blocked attempts) are in the control panel. You don't need "
                          "administrator rights for that, only the password.",
                       10).pack(fill="x", pady=(16, 12))
            self.button(b, "Open control panel", self.open_panel, primary=True).pack(fill="x", pady=3)
            self.button(b, "Update block-list", self.update_list).pack(fill="x", pady=3)
            self.button(b, "Uninstall SafeGate...", self.uninstall).pack(fill="x", pady=3)
            self.label(b, f"Version {sg.VERSION}   -   {SITE}", 9).pack(side="bottom", fill="x")
            self.poll_status()

        def poll_status(self):
            if not (hasattr(self, "state_lbl") and self.state_lbl.winfo_exists()):
                return                      # dashboard was closed
            try:
                url = f"http://127.0.0.1:{sg.WEB_PORT}/api/status"
                req = urllib.request.Request(url, headers={"Host": f"127.0.0.1:{sg.WEB_PORT}"})
                with urllib.request.urlopen(req, timeout=0.7) as r:
                    st = json.loads(r.read())
                state = st["state"]
                if state == "active":
                    self.state_lbl.config(text="Protected", fg=OK)
                    self.detail_lbl.config(text=f"{st['blocklist_size']:,} sites on the block-list.")
                elif state == "paused":
                    self.state_lbl.config(text="Paused", fg=WARN)
                    self.detail_lbl.config(text=f"Back on automatically in about {st['minutes_left']} min.")
                else:
                    self.state_lbl.config(text="Turned off", fg=BAD)
                    self.detail_lbl.config(text="Open the control panel to turn it back on.")
                if st.get("images_supported"):
                    self.images_lbl.config(text="Images: blocked in your browsers" if st.get("images")
                                           else "Images: shown normally")
                else:
                    self.images_lbl.config(text="")
            except Exception:
                self.state_lbl.config(text="Starting...", fg=MUTED)
                self.detail_lbl.config(text="If this lasts more than a minute, restart your computer.")
            self.poll_job = self.root.after(4000, self.poll_status)

        def open_panel(self):
            webbrowser.open(f"http://localhost:{sg.WEB_PORT}")

        def update_list(self):
            def work():
                lines = []
                ok = sg.update_blocklist(log=lines.append)
                self.q.put(("call", lambda: messagebox.showinfo(
                    "Block-list", "Block-list updated." if ok else "\n".join(lines) or "Update failed.")))
            threading.Thread(target=work, daemon=True).start()

        def uninstall(self):
            pw = simpledialog.askstring("Uninstall SafeGate", "Enter your SafeGate password:",
                                        show="*", parent=self.root)
            if pw is None:
                return
            with sg._cfg_lock:
                ok, err = sg.verify_password(sg.load_config(), pw)
            if not ok:
                return messagebox.showerror("Uninstall SafeGate", err)
            if not messagebox.askyesno("Uninstall SafeGate",
                                       "Remove SafeGate and stop filtering this computer?"):
                return

            def work():
                try:
                    sg.uninstall_everything(log=lambda m: None)
                    self.q.put(("call", self.after_uninstall))
                except Exception as e:
                    self.q.put(("call", lambda: messagebox.showerror("Uninstall SafeGate", str(e))))
            threading.Thread(target=work, daemon=True).start()

        def after_uninstall(self):
            messagebox.showinfo("SafeGate removed",
                                "SafeGate has been removed and your internet settings restored.")
            self.password = ""
            self.ack.set(False)
            self.show_welcome()

    root = tk.Tk()
    run_gui.app = App(root)       # kept so tests can drive the window
    root.mainloop()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sg.main()          # command-line mode (also used by the background service)
    else:
        run_gui()
