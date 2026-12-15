#!/usr/bin/env python3
"""
SafeGate - a free, open-source, password-protected content filter.

How it works
------------
SafeGate runs a small DNS server on your computer (127.0.0.1) and points your
system's DNS at it. Every website lookup passes through SafeGate first:

  1. Allow-list        -> always allowed (you add these, password required)
  2. Blocked TLDs      -> .xxx .porn .sex .adult
  3. Block-list        -> built-in list + a big community list you can update
  4. Keyword filter    -> hostnames containing obvious adult keywords
  5. Everything else   -> forwarded to CleanBrowsing's "Family" DNS filter,
                          which blocks adult sites, proxies/VPN sites and
                          enforces SafeSearch on Google, Bing and YouTube.

A background watchdog re-applies the DNS settings every minute, so changing
them by hand is quickly undone. Changing the settings (pausing, disabling,
allow-listing, uninstalling...) requires the SafeGate password.

Only the standard library is used. Python 3.8+ required.

Usage (run as Administrator on Windows / with sudo on macOS and Linux):
    safegate.py setup            first-time install
    safegate.py status           show protection status
    safegate.py panel            open the web control panel (http://localhost:8787)
    safegate.py images on|off    block all images in Chrome/Edge/Brave (off needs password)
    safegate.py disable [-m 30]  pause protection (password) for N minutes
    safegate.py enable           resume protection
    safegate.py allow site.com   allow-list a site (password)
    safegate.py unallow site.com remove from allow-list (password)
    safegate.py block site.com   add a site to the block-list
    safegate.py unblock site.com remove a custom block (password)
    safegate.py test site.com    show how SafeGate would treat a site
    safegate.py report [-d 7]    show blocked attempts
    safegate.py update-blocklist download the latest community block-list
    safegate.py change-password  change the password
    safegate.py uninstall        remove SafeGate (password)
"""

import argparse
import collections
import getpass
import hashlib
import hmac
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime, timedelta

VERSION = "1.2.0"
SYSTEM = platform.system()
FROZEN = bool(getattr(sys, "frozen", False))      # True inside the packaged .exe

# A windowed .exe has no console, so print() would crash without this.
for _stream in ("stdout", "stderr"):
    if getattr(sys, _stream) is None:
        setattr(sys, _stream, open(os.devnull, "w"))

# --------------------------------------------------------------------------
# Paths / constants
# --------------------------------------------------------------------------
if SYSTEM == "Windows":
    DEFAULT_HOME = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "SafeGate")
elif SYSTEM == "Darwin":
    DEFAULT_HOME = "/Library/Application Support/SafeGate"
else:
    DEFAULT_HOME = "/var/lib/safegate"

HOME = os.environ.get("SAFEGATE_HOME", DEFAULT_HOME)
PORT = int(os.environ.get("SAFEGATE_PORT", "53"))
WEB_PORT = int(os.environ.get("SAFEGATE_WEB_PORT", "8787"))
CONFIG_PATH = os.path.join(HOME, "config.json")
BLOCKLIST_PATH = os.path.join(HOME, "blocklist.txt")
LOG_PATH = os.path.join(HOME, "blocked.log")
DNS_BACKUP_PATH = os.path.join(HOME, "dns_backup.json")
INSTALLED_SCRIPT = os.path.join(HOME, "safegate.py")

BLOCKLIST_URL = ("https://raw.githubusercontent.com/StevenBlack/hosts/"
                 "master/alternates/porn-only/hosts")

DEFAULT_CONFIG = {
    "password_salt": None,
    "password_hash": None,
    "iterations": 200_000,
    "failed_attempts": 0,
    "locked_until": 0,
    "enabled": True,          # False = disabled until `enable` is run
    "paused_until": 0,        # unix time; protection resumes automatically
    "allow": [],
    "block": [],
    "block_images": False,    # strict mode: browsers show no images (allow-list excepted)
    # CleanBrowsing "Family" filter: adult + proxy/VPN blocking + SafeSearch.
    "upstream": ["185.228.168.168", "185.228.169.168"],
    # Used only while protection is paused.
    "bypass_upstream": ["1.1.1.1", "8.8.8.8"],
    "blocklist_url": BLOCKLIST_URL,
}

BLOCKED_TLDS = {"xxx", "porn", "sex", "adult", "sexy"}

# Obvious adult keywords. Kept short on purpose to limit false positives;
# anything wrongly caught can be fixed with `safegate.py allow`.
KEYWORDS = ("porn", "hentai", "xvideos", "xnxx", "xhamster", "redtube",
            "youporn", "brazzers", "chaturbate", "onlyfans", "camgirl",
            "livejasmin", "stripchat", "bangbros", "spankbang")

BUILTIN_BLOCK = {
    "pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com",
    "youporn.com", "onlyfans.com", "chaturbate.com", "stripchat.com",
    "spankbang.com", "brazzers.com", "eporner.com", "tube8.com", "rule34.xxx",
    "e621.net", "nhentai.net", "motherless.com", "livejasmin.com",
}

# Encrypted-DNS (DoH) providers: blocking them stops browsers from tunnelling
# around SafeGate. (Firefox's "canary" domain tells it to keep DoH off.)
DOH_HOSTS = {
    "dns.google", "dns.google.com", "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
    "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "doh.dns.sb",
    "dns.adguard.com", "doh.mullvad.net", "dns64.dns.google",
}
DOH_CANARY = "use-application-dns.net"


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
class SafeGateError(Exception):
    """A problem the user should be told about in plain words."""


def die(msg, code=1):
    raise SafeGateError(msg)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def is_admin():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def require_admin():
    if not is_admin():
        if os.name == "nt":
            die("please run this from an Administrator Command Prompt/PowerShell.")
        die("please run this with sudo (root).")


def parse_domain(s):
    s = s.strip().lower()
    s = s.split("://")[-1].split("/")[0].split(":")[0].strip(".")
    if s.startswith("www."):
        s = s[4:]
    ok = s and "." in s and all(c.isalnum() or c in "-._" for c in s)
    if not ok:
        raise ValueError(f"'{s}' doesn't look like a valid domain (example: example.com)")
    return s


def norm_domain(s):
    try:
        return parse_domain(s)
    except ValueError as e:
        die(str(e))


def suffixes(name):
    """a.b.example.com -> a.b.example.com, b.example.com, example.com"""
    labels = name.split(".")
    for i in range(len(labels) - 1):
        yield ".".join(labels[i:])


# --------------------------------------------------------------------------
# Config + password
# --------------------------------------------------------------------------
def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg.update(json.load(f))
    except FileNotFoundError:
        pass
    return cfg


def save_config(cfg):
    os.makedirs(HOME, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def secure_home():
    os.makedirs(HOME, exist_ok=True)
    if os.name == "nt":
        # SYSTEM and Administrators only (locale-independent SIDs).
        run(["icacls", HOME, "/inheritance:r", "/grant:r",
             "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
    else:
        os.chmod(HOME, 0o700)


def _hash(password, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)


def set_password(cfg, password):
    salt = os.urandom(16)
    cfg["password_salt"] = salt.hex()
    cfg["password_hash"] = _hash(password, salt, cfg["iterations"]).hex()


_cfg_lock = threading.RLock()


def verify_password(cfg, pw):
    """Check a password. Returns (ok, error_message). Applies the lock-out."""
    now = time.time()
    if cfg["locked_until"] > now:
        return False, f"Too many wrong passwords. Try again in {int(cfg['locked_until'] - now)}s."
    expected = bytes.fromhex(cfg["password_hash"])
    actual = _hash(pw, bytes.fromhex(cfg["password_salt"]), cfg["iterations"])
    if hmac.compare_digest(expected, actual):
        if cfg["failed_attempts"]:
            cfg["failed_attempts"] = 0
            save_config(cfg)
        return True, ""
    cfg["failed_attempts"] += 1
    if cfg["failed_attempts"] >= 5:
        cfg["failed_attempts"] = 0
        cfg["locked_until"] = now + 300
        save_config(cfg)
        return False, "Wrong password. Locked for 5 minutes."
    save_config(cfg)
    return False, "Wrong password."


def require_password(prompt="SafeGate password: "):
    """Admin check + password check with lock-out after 5 wrong tries."""
    require_admin()
    cfg = load_config()
    if not cfg["password_hash"]:
        die("SafeGate isn't set up yet. Run: safegate.py setup")
    if cfg["locked_until"] > time.time():
        die(f"too many wrong passwords. Try again in {int(cfg['locked_until'] - time.time())}s.")
    ok, err = verify_password(cfg, getpass.getpass(prompt))
    if not ok:
        die(err[0].lower() + err[1:])
    return cfg


def prompt_new_password():
    while True:
        p1 = getpass.getpass("Choose a SafeGate password (8+ chars): ")
        if len(p1) < 8:
            print("Too short - use at least 8 characters.")
            continue
        if p1 != getpass.getpass("Confirm password: "):
            print("Passwords didn't match.")
            continue
        return p1


# --------------------------------------------------------------------------
# Filtering logic
# --------------------------------------------------------------------------
class Config:
    """Cached config that reloads when the file changes."""
    def __init__(self):
        self._data, self._mtime, self._checked = None, None, 0.0

    def get(self):
        now = time.time()
        if self._data is None or now - self._checked > 2:
            self._checked = now
            try:
                m = os.stat(CONFIG_PATH).st_mtime_ns
            except OSError:
                m = None
            if self._data is None or m != self._mtime:
                self._data, self._mtime = load_config(), m
        return self._data


def is_active(cfg):
    return cfg["enabled"] and time.time() >= cfg["paused_until"]


class Filter:
    def __init__(self, config):
        self.config = config
        self._domains = set()
        self._mtime = None
        self._checked = 0.0

    def _reload(self):
        now = time.time()
        if now - self._checked < 5 and self._mtime is not None:
            return
        self._checked = now
        try:
            m = os.stat(BLOCKLIST_PATH).st_mtime_ns
        except OSError:
            m = -1
        if m == self._mtime:
            return
        self._mtime = m
        domains = set()
        try:
            with open(BLOCKLIST_PATH, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.split("#", 1)[0].strip().lower()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1"):
                        d = parts[1]
                    elif len(parts) == 1:
                        d = parts[0]
                    else:
                        continue
                    if "." in d and d not in ("localhost", "localhost.localdomain"):
                        domains.add(d)
        except OSError:
            pass
        self._domains = domains

    def size(self):
        self._reload()
        return len(self._domains)

    def check(self, name):
        """Return None if allowed, 'canary' for the DoH canary, else a reason."""
        name = name.lower().rstrip(".")
        if not name:
            return None
        cfg = self.config.get()
        allow = set(cfg["allow"])
        for s in suffixes(name):
            if s in allow:
                return None
        if name == DOH_CANARY:
            return "canary"
        if name in DOH_HOSTS:
            return "encrypted-dns"
        if name.rsplit(".", 1)[-1] in BLOCKED_TLDS:
            return "tld"
        self._reload()
        custom = set(cfg["block"])
        for s in suffixes(name):
            if s in BUILTIN_BLOCK or s in custom or s in self._domains:
                return "blocklist"
        for kw in KEYWORDS:
            if kw in name:
                return "keyword"
        return None


# --------------------------------------------------------------------------
# DNS wire format
# --------------------------------------------------------------------------
def parse_question(data):
    """Return (name, qtype, qclass, end_offset) or None."""
    if len(data) < 17:
        return None
    flags, qd = struct.unpack("!HH", data[2:6])
    if flags & 0x8000 or ((flags >> 11) & 0xF) != 0 or qd != 1:
        return None
    i, labels = 12, []
    while True:
        if i >= len(data):
            return None
        n = data[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0:
            return None
        i += 1
        labels.append(data[i:i + n].decode("ascii", "ignore"))
        i += n
    if i + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    return ".".join(labels).lower(), qtype, qclass, i + 4


def build_response(query, qend, rcode, answer=b""):
    flags = struct.unpack("!H", query[2:4])[0]
    new_flags = 0x8000 | 0x0080 | (flags & 0x0100) | rcode      # QR + RA + RD
    header = query[:2] + struct.pack("!HHHHH", new_flags, 1, 1 if answer else 0, 0, 0)
    return header + query[12:qend] + answer


def block_answer(qtype):
    rdata = b"\x00" * 4 if qtype == 1 else b"\x00" * 16 if qtype == 28 else None
    if rdata is None:
        return None
    return b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(rdata)) + rdata


def make_query(name, qtype=1):
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return hdr + q + struct.pack("!HH", qtype, 1)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def forward(data, servers, tcp=False):
    for server in servers:
        try:
            if tcp:
                with socket.create_connection((server, 53), timeout=3) as s:
                    s.sendall(struct.pack("!H", len(data)) + data)
                    n = struct.unpack("!H", recv_exact(s, 2))[0]
                    return recv_exact(s, n)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(data, (server, 53))
                while True:
                    resp, _ = s.recvfrom(65535)
                    if resp[:2] == data[:2]:
                        return resp
        except OSError:
            continue
    return None


# --------------------------------------------------------------------------
# Query handling + logging
# --------------------------------------------------------------------------
CONFIG = Config()
FILTER = Filter(CONFIG)
_log_lock = threading.Lock()
_last_logged = {}


def log_block(name, reason):
    now = time.time()
    if now - _last_logged.get(name, 0) < 30:
        return
    _last_logged[name] = now
    name = re.sub(r"[^a-z0-9._-]", "?", name)[:253]
    line = f"{datetime.now().isoformat(timespec='seconds')}\t{name}\t{reason}\n"
    with _log_lock:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            pass


def handle_query(data, tcp=False):
    cfg = CONFIG.get()
    active = is_active(cfg)
    parsed = parse_question(data)
    if parsed and active:
        name, qtype, qclass, qend = parsed
        reason = FILTER.check(name)
        if reason == "canary":
            return build_response(data, qend, 3)          # NXDOMAIN
        if reason:
            log_block(name, reason)
            ans = block_answer(qtype) if qclass == 1 else None
            if ans:
                return build_response(data, qend, 0, ans)
            return build_response(data, qend, 3)
    servers = cfg["upstream"] if active else cfg["bypass_upstream"]
    resp = forward(data, servers, tcp)
    if resp is None and parsed:
        return build_response(data, parsed[3], 2)         # SERVFAIL
    return resp


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            resp = handle_query(data)
        except Exception:
            resp = None
        if resp:
            sock.sendto(resp, self.client_address)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                n = struct.unpack("!H", recv_exact(self.request, 2))[0]
                data = recv_exact(self.request, n)
                resp = handle_query(data, tcp=True)
                if not resp:
                    return
                self.request.sendall(struct.pack("!H", len(resp)) + resp)
        except Exception:
            return


class _UDP4(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = True


class _UDP6(_UDP4):
    address_family = socket.AF_INET6


class _TCP4(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _TCP6(_TCP4):
    address_family = socket.AF_INET6


def start_servers():
    servers = []
    for cls, handler, addr, required in (
        (_UDP4, _UDPHandler, "127.0.0.1", True),
        (_TCP4, _TCPHandler, "127.0.0.1", True),
        (_UDP6, _UDPHandler, "::1", False),
        (_TCP6, _TCPHandler, "::1", False),
    ):
        try:
            srv = cls((addr, PORT), handler)
        except OSError as e:
            if required:
                die(f"cannot listen on {addr}:{PORT} ({e}). "
                    "Is another DNS service (dnsmasq, Pi-hole...) using port 53?")
            continue
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
    return servers


def self_test(name="xvideos.com"):
    """Ask the local SafeGate server about a blocked site."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(make_query(name), ("127.0.0.1", PORT))
            resp, _ = s.recvfrom(4096)
        return resp[-4:] == b"\x00\x00\x00\x00" and struct.unpack("!H", resp[6:8])[0] >= 1
    except OSError:
        return False


# --------------------------------------------------------------------------
# System DNS configuration (per OS)
# --------------------------------------------------------------------------
def _ps(script):
    return run(["powershell", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-Command", script])


def _read_backup():
    try:
        with open(DNS_BACKUP_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_backup(obj):
    with open(DNS_BACKUP_PATH, "w", encoding="utf-8") as f:
        json.dump(obj, f)


# ---- Windows
def _win_apply():
    if _read_backup() is None:
        r = _ps("Get-DnsClientServerAddress -AddressFamily IPv4 | "
                "Select-Object InterfaceIndex,ServerAddresses | ConvertTo-Json -Compress")
        try:
            data = json.loads(r.stdout or "[]")
        except ValueError:
            data = []
        if isinstance(data, dict):
            data = [data]
        _write_backup(data)
    _ps("Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { "
        "Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex "
        "-ServerAddresses ('127.0.0.1','::1') }")


def _win_restore():
    backup = _read_backup() or []
    saved = {int(i["InterfaceIndex"]): i.get("ServerAddresses") or [] for i in backup}
    r = _ps("(Get-NetAdapter).ifIndex | ConvertTo-Json -Compress")
    try:
        idx = json.loads(r.stdout or "[]")
    except ValueError:
        idx = []
    if isinstance(idx, int):
        idx = [idx]
    for i in idx:
        addrs = [a for a in saved.get(i, []) if a not in ("127.0.0.1", "::1")]
        if addrs:
            quoted = ",".join(f"'{a}'" for a in addrs)
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {i} -ServerAddresses ({quoted})")
        else:
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {i} -ResetServerAddresses")


# ---- macOS
def _mac_services():
    out = run(["networksetup", "-listallnetworkservices"]).stdout.splitlines()[1:]
    return [l.strip() for l in out if l.strip() and not l.startswith("*")]


def _mac_apply():
    if _read_backup() is None:
        backup = {}
        for s in _mac_services():
            out = run(["networksetup", "-getdnsservers", s]).stdout.strip()
            backup[s] = [] if "aren't any" in out else out.splitlines()
        _write_backup(backup)
    for s in _mac_services():
        run(["networksetup", "-setdnsservers", s, "127.0.0.1", "::1"])


def _mac_restore():
    backup = _read_backup() or {}
    for s in _mac_services():
        servers = [a for a in backup.get(s, []) if a not in ("127.0.0.1", "::1")]
        run(["networksetup", "-setdnsservers", s] + (servers or ["Empty"]))


# ---- Linux
_RESOLV = "/etc/resolv.conf"
_RESOLV_WANTED = "# Managed by SafeGate\nnameserver 127.0.0.1\nnameserver ::1\n"


def _linux_apply():
    if _read_backup() is None:
        if os.path.islink(_RESOLV):
            _write_backup({"symlink": os.readlink(_RESOLV)})
        else:
            try:
                with open(_RESOLV, "r") as f:
                    _write_backup({"content": f.read()})
            except OSError:
                _write_backup({"content": ""})
    try:
        if not os.path.islink(_RESOLV):
            with open(_RESOLV, "r") as f:
                if f.read() == _RESOLV_WANTED:
                    return
        if os.path.lexists(_RESOLV):
            os.unlink(_RESOLV)
        with open(_RESOLV, "w") as f:
            f.write(_RESOLV_WANTED)
    except OSError as e:
        print(f"SafeGate: could not update {_RESOLV}: {e}", file=sys.stderr)


def _linux_restore():
    backup = _read_backup() or {}
    try:
        if os.path.lexists(_RESOLV):
            os.unlink(_RESOLV)
        if "symlink" in backup:
            os.symlink(backup["symlink"], _RESOLV)
        else:
            with open(_RESOLV, "w") as f:
                f.write(backup.get("content") or "nameserver 1.1.1.1\nnameserver 8.8.8.8\n")
    except OSError as e:
        print(f"SafeGate: could not restore {_RESOLV}: {e}", file=sys.stderr)


def apply_dns():
    {"Windows": _win_apply, "Darwin": _mac_apply}.get(SYSTEM, _linux_apply)()


def restore_dns():
    {"Windows": _win_restore, "Darwin": _mac_restore}.get(SYSTEM, _linux_restore)()
    try:
        os.remove(DNS_BACKUP_PATH)
    except OSError:
        pass


# --------------------------------------------------------------------------
# Image blocking (strict mode) - done with browser policies
# --------------------------------------------------------------------------
# Chrome, Edge, Brave and Chromium obey the "DefaultImagesSetting" policy
# (2 = no site may show images). SafeGate sets it where the user can't undo it
# without administrator rights, re-applies it every few seconds, and lets sites
# on the allow-list ("ImagesAllowedForUrls") keep their images.
# Firefox, Opera and Vivaldi have no equivalent policy, so they are not covered.
_WIN_POLICY_KEYS = (
    ("Google Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Microsoft Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Brave", r"SOFTWARE\Policies\BraveSoftware\Brave"),
    ("Chromium", r"SOFTWARE\Policies\Chromium"),
)
_LINUX_POLICY_DIRS = (
    "/etc/opt/chrome/policies/managed",
    "/etc/chromium/policies/managed",
    "/etc/opt/edge/policies/managed",
    "/etc/brave/policies/managed",
)
_POLICY_FILE = "safegate-images.json"
_IMG_VALUE = "DefaultImagesSetting"
_IMG_ALLOW_KEY = "ImagesAllowedForUrls"


def images_supported():
    return SYSTEM in ("Windows", "Linux")


def want_image_block(cfg):
    """Images are blocked only while strict mode is on AND protection is active."""
    return bool(cfg.get("block_images")) and is_active(cfg)


def image_exceptions(cfg):
    return sorted({"[*.]" + d for d in cfg["allow"]})


def _win_set_images(enable, patterns):
    import winreg
    access = winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    changed = False
    for _name, path in _WIN_POLICY_KEYS:
        try:
            if enable:
                key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, access)
            else:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, access)
        except OSError:
            continue                                   # browser policy key doesn't exist: nothing to undo
        with key:
            try:
                current = winreg.QueryValueEx(key, _IMG_VALUE)[0]
            except OSError:
                current = None
            have = []
            try:
                with winreg.OpenKey(key, _IMG_ALLOW_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as sub:
                    i, found = 0, {}
                    while True:
                        try:
                            n, v, _t = winreg.EnumValue(sub, i)
                        except OSError:
                            break
                        found[n] = v
                        i += 1
                    have = [found[k] for k in sorted(found, key=lambda x: (len(x), x))]
            except OSError:
                pass
            if enable:
                if current != 2:
                    winreg.SetValueEx(key, _IMG_VALUE, 0, winreg.REG_DWORD, 2)
                    changed = True
                if have != patterns:
                    if have:
                        winreg.DeleteKeyEx(key, _IMG_ALLOW_KEY, winreg.KEY_WOW64_64KEY)
                    if patterns:
                        with winreg.CreateKeyEx(key, _IMG_ALLOW_KEY, 0, access) as sub:
                            for i, pat in enumerate(patterns, 1):
                                winreg.SetValueEx(sub, str(i), 0, winreg.REG_SZ, pat)
                    changed = True
            else:
                if current is not None:
                    winreg.DeleteValue(key, _IMG_VALUE)
                    changed = True
                if have:
                    winreg.DeleteKeyEx(key, _IMG_ALLOW_KEY, winreg.KEY_WOW64_64KEY)
                    changed = True
    return changed


def _linux_set_images(enable, patterns):
    root = os.environ.get("SAFEGATE_POLICY_ROOT", "")
    changed = False
    for d in _LINUX_POLICY_DIRS:
        path = os.path.join(root + d, _POLICY_FILE)
        if enable:
            data = {_IMG_VALUE: 2}
            if patterns:
                data[_IMG_ALLOW_KEY] = patterns
            text = json.dumps(data, indent=2)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    if f.read() == text:
                        continue
            except OSError:
                pass
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o644)                      # browsers run as the user and must read it
            changed = True
        elif os.path.exists(path):
            os.remove(path)
            changed = True
    return changed


def sync_image_policy(cfg=None):
    """Make the browsers' image policy match the settings. Returns True if anything changed."""
    cfg = cfg or load_config()
    enable = want_image_block(cfg)
    patterns = image_exceptions(cfg) if enable else []
    try:
        if SYSTEM == "Windows":
            return _win_set_images(enable, patterns)
        if SYSTEM == "Linux":
            return _linux_set_images(enable, patterns)
    except Exception as e:
        print(f"SafeGate: could not update the browsers' image policy: {e}", file=sys.stderr)
    return False


def remove_image_policy():
    cfg = dict(load_config())
    cfg["block_images"] = False
    return sync_image_policy(cfg)


def detect_browsers():
    """Return (covered, not_covered): browser names found on this computer."""
    def found(paths):
        return any(p and os.path.exists(p) for p in paths)
    if SYSTEM == "Windows":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        la = os.environ.get("LOCALAPPDATA", "")
        j = os.path.join
        covered = {
            "Google Chrome": [j(pf, "Google", "Chrome", "Application", "chrome.exe"),
                              j(pf86, "Google", "Chrome", "Application", "chrome.exe"),
                              la and j(la, "Google", "Chrome", "Application", "chrome.exe")],
            "Microsoft Edge": [j(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
                               j(pf, "Microsoft", "Edge", "Application", "msedge.exe")],
            "Brave": [j(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                      j(pf86, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                      la and j(la, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")],
        }
        other = {
            "Firefox": [j(pf, "Mozilla Firefox", "firefox.exe"), j(pf86, "Mozilla Firefox", "firefox.exe")],
            "Opera": [la and j(la, "Programs", "Opera", "opera.exe"),
                      la and j(la, "Programs", "Opera GX", "opera.exe"), j(pf, "Opera", "opera.exe")],
            "Vivaldi": [la and j(la, "Vivaldi", "Application", "vivaldi.exe"),
                        j(pf, "Vivaldi", "Application", "vivaldi.exe")],
        }
    else:
        w = shutil.which
        covered = {"Google Chrome": [w("google-chrome")], "Chromium": [w("chromium") or w("chromium-browser")],
                   "Microsoft Edge": [w("microsoft-edge")], "Brave": [w("brave-browser")]}
        other = {"Firefox": [w("firefox")]}
    return ([n for n, ps in covered.items() if found(ps)],
            [n for n, ps in other.items() if found(ps)])


# --------------------------------------------------------------------------
# Auto-start service (per OS)
# --------------------------------------------------------------------------
SERVICE_NAME = "safegate"
UNIT_PATH = "/etc/systemd/system/safegate.service"
PLIST_PATH = "/Library/LaunchDaemons/com.safegate.plist"


def program_path():
    """Where the installed copy of SafeGate lives."""
    return os.path.join(HOME, "SafeGate.exe") if FROZEN else INSTALLED_SCRIPT


def service_command():
    """The command the OS service runs at startup."""
    return [program_path(), "run"] if FROZEN else [sys.executable, INSTALLED_SCRIPT, "run"]


def deploy_program():
    """Copy SafeGate into its protected data folder."""
    src = sys.executable if FROZEN else os.path.abspath(__file__)
    dst = program_path()
    if os.path.abspath(src).lower() != os.path.abspath(dst).lower():
        shutil.copy2(src, dst)


def install_service():
    cmd = service_command()
    args_str = " ".join(f'"{c}"' for c in cmd[1:])
    if SYSTEM == "Windows":
        q = lambda t: t.replace("'", "''")
        script = (
            f"$a = New-ScheduledTaskAction -Execute '{q(cmd[0])}' "
            f"-Argument '{q(args_str)}'; "
            "$t1 = New-ScheduledTaskTrigger -AtStartup; "
            # second trigger: every minute. If SafeGate was killed, this starts it again.
            "$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date) "
            "-RepetitionInterval (New-TimeSpan -Minutes 1) "
            "-RepetitionDuration (New-TimeSpan -Days 3650); "
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
            "$s = New-ScheduledTaskSettingsSet -RestartCount 999 "
            "-RestartInterval (New-TimeSpan -Minutes 1) "
            "-ExecutionTimeLimit (New-TimeSpan -Seconds 0) "   # 0 = never auto-stop (default is 72h!)
            "-MultipleInstances IgnoreNew -StartWhenAvailable "
            "-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries; "
            "Register-ScheduledTask -TaskName 'SafeGate' -Action $a -Trigger @($t1,$t2) "
            "-Principal $p -Settings $s -Force | Out-Null")
        r = _ps(script)
        if r.returncode:
            print("  (advanced startup task failed; using the basic one)\n  " + (r.stderr or "").strip()[:200])
            tr = " ".join(f'"{c}"' for c in cmd)
            run(["schtasks", "/Delete", "/TN", "SafeGate", "/F"])
            r = run(["schtasks", "/Create", "/TN", "SafeGate", "/TR", tr, "/SC", "ONSTART",
                     "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"])
            if r.returncode:
                die("could not create the startup task: " + (r.stderr or r.stdout))
        run(["schtasks", "/Run", "/TN", "SafeGate"])
    elif SYSTEM == "Darwin":
        args = "".join(f"<string>{c}</string>" for c in cmd)
        with open(PLIST_PATH, "w") as f:
            f.write('<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                    '<plist version="1.0"><dict>'
                    '<key>Label</key><string>com.safegate</string>'
                    f'<key>ProgramArguments</key><array>{args}</array>'
                    '<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>'
                    '</dict></plist>\n')
        run(["launchctl", "unload", PLIST_PATH])
        run(["launchctl", "load", "-w", PLIST_PATH])
    else:
        with open(UNIT_PATH, "w") as f:
            f.write("[Unit]\nDescription=SafeGate content filter\nAfter=network.target\n\n"
                    f"[Service]\nExecStart={' '.join(cmd)}\nRestart=always\nRestartSec=2\n\n"
                    "[Install]\nWantedBy=multi-user.target\n")
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", SERVICE_NAME])


def remove_service():
    if SYSTEM == "Windows":
        run(["schtasks", "/End", "/TN", "SafeGate"])
        run(["schtasks", "/Delete", "/TN", "SafeGate", "/F"])
    elif SYSTEM == "Darwin":
        run(["launchctl", "unload", "-w", PLIST_PATH])
        try:
            os.remove(PLIST_PATH)
        except OSError:
            pass
    else:
        run(["systemctl", "disable", "--now", SERVICE_NAME])
        try:
            os.remove(UNIT_PATH)
        except OSError:
            pass
        run(["systemctl", "daemon-reload"])


def shortcut_path():
    return os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop", "SafeGate Panel.url")


def create_shortcut():
    if SYSTEM != "Windows":
        return
    try:
        with open(shortcut_path(), "w") as f:
            f.write(f"[InternetShortcut]\nURL=http://localhost:{WEB_PORT}\n")
    except OSError:
        pass


def remove_shortcut():
    if SYSTEM == "Windows":
        try:
            os.remove(shortcut_path())
        except OSError:
            pass


# --------------------------------------------------------------------------
# Block-list updates
# --------------------------------------------------------------------------
def update_blocklist(url=None, log=print):
    url = url or load_config()["blocklist_url"]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SafeGate/" + VERSION})
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8", "ignore")
    except Exception as e:
        log(f"  Could not download the list ({e}). Built-in rules and the "
            "CleanBrowsing filter still protect you.")
        return False
    count = sum(1 for l in text.splitlines() if l.strip() and not l.startswith("#"))
    os.makedirs(HOME, exist_ok=True)
    with open(BLOCKLIST_PATH, "w", encoding="utf-8") as f:
        f.write(text)
    log(f"  Saved ~{count:,} entries.")
    return True


# --------------------------------------------------------------------------
# Install / uninstall (shared by the command line and the GUI app)
# --------------------------------------------------------------------------
def is_installed():
    try:
        return bool(load_config()["password_hash"])
    except OSError:
        return False


def check_environment():
    if SYSTEM == "Windows" and not FROZEN and "windowsapps" in sys.executable.lower():
        die("this Python came from the Microsoft Store, which the background service can't use.\n"
            "Install Python from python.org (tick 'Install for all users' and 'Add to PATH'), then retry.")


def install_everything(password, log=print, skip_blocklist=False, block_images=False):
    """Full install. Returns True if the filter is answering afterwards."""
    require_admin()
    check_environment()
    cfg = load_config()
    if cfg["password_hash"]:
        die("SafeGate is already set up. Uninstall it first to start over.")
    log("Securing SafeGate's settings...")
    set_password(cfg, password)
    cfg["block_images"] = bool(block_images)
    secure_home()
    save_config(cfg)
    log("Copying program files...")
    deploy_program()
    if not skip_blocklist:
        log("Downloading the block-list (this can take a minute)...")
        update_blocklist(log=log)
    log("Installing the always-on background service...")
    install_service()
    create_shortcut()
    if block_images:
        log("Blocking images in your web browsers...")
        sync_image_policy(cfg)
    log("Starting the filter...")
    for _ in range(15):
        if self_test():
            return True
        time.sleep(1)
    return self_test()


def uninstall_everything(log=print):
    """Restore DNS, remove the service and wipe SafeGate's data. (Caller checks the password.)"""
    require_admin()
    log("Restoring your original internet settings...")
    restore_dns()
    log("Allowing images in your browsers again...")
    remove_image_policy()
    log("Removing the background service...")
    remove_service()
    remove_shortcut()
    time.sleep(1)
    shutil.rmtree(HOME, ignore_errors=True)   # also forgets the password, so you can reinstall


# --------------------------------------------------------------------------
# Web control panel  (http://localhost:8787)
# --------------------------------------------------------------------------
_sessions = {}                      # token -> expiry time
SESSION_SECONDS = 30 * 60

PANEL_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SafeGate</title>
<style>
:root{--bg:#f4f6f9;--card:#fff;--ink:#14213d;--muted:#5c677d;--line:#e1e5eb;--accent:#1f6feb;
--ok:#1a7f4b;--warn:#a86a00;--bad:#c0392b}
@media(prefers-color-scheme:dark){:root{--bg:#0e1420;--card:#172033;--ink:#e8ecf3;--muted:#9aa5b8;
--line:#27324a;--accent:#5b9dff;--ok:#4cc38a;--warn:#e0a84a;--bad:#ef7b6d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:680px;margin:0 auto;padding:24px 16px 64px}
header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px}
h1{font-size:26px;margin:0;letter-spacing:-.02em}
h2{font-size:15px;margin:0 0 12px;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:14px}
.pill{padding:5px 12px;border-radius:999px;font-size:14px;font-weight:600;border:1px solid currentColor}
.pill.active{color:var(--ok)}.pill.paused{color:var(--warn)}.pill.disabled,.pill.offline{color:var(--bad)}
.stats{display:flex;gap:28px;margin-bottom:6px}
.stats b{display:block;font-size:24px}.stats span{color:var(--muted);font-size:14px}
p{margin:8px 0 0;color:var(--muted)}
.row{display:flex;flex-wrap:wrap;gap:8px}
input{flex:1;min-width:140px;padding:10px 12px;border:1px solid var(--line);border-radius:9px;
background:var(--bg);color:var(--ink);font:inherit}
button{padding:10px 14px;border:1px solid var(--line);border-radius:9px;background:var(--card);
color:var(--ink);font:inherit;font-weight:600;cursor:pointer}
button:hover{border-color:var(--accent)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
button.danger{color:var(--bad)}
ul{list-style:none;padding:0;margin:0 0 12px}
li{display:flex;justify-content:space-between;align-items:center;padding:7px 0;border-bottom:1px solid var(--line)}
li:last-child{border:0}li button{padding:3px 9px;font-size:13px}
.empty{color:var(--muted);font-size:14px}
.err{color:var(--bad)}.okmsg{color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:14px}
td{padding:5px 0;border-bottom:1px solid var(--line)}td:first-child{width:56px;color:var(--muted)}
form{display:flex;flex-wrap:wrap;gap:8px}
</style></head><body><main>
<header><h1>SafeGate</h1><span id="pill" class="pill">...</span></header>

<section class="card">
  <div class="stats">
    <div><b id="sBlock">-</b><span>sites on block-list</span></div>
    <div><b id="sAllow">-</b><span>allowed sites</span></div>
  </div>
  <p id="stateText"></p>
</section>

<section class="card" id="loginCard">
  <h2>Unlock to make changes</h2>
  <form id="loginForm">
    <input type="password" id="pw" placeholder="SafeGate password" autocomplete="current-password" required>
    <button class="primary">Unlock</button>
  </form>
  <p id="loginErr" class="err"></p>
</section>

<div id="admin" hidden>
  <section class="card">
    <h2>Protection</h2>
    <div class="row">
      <button data-pause="15">Pause 15 min</button>
      <button data-pause="30">Pause 30 min</button>
      <button data-pause="60">Pause 1 hour</button>
      <button data-pause="0" class="danger">Turn off</button>
      <button id="enableBtn" class="primary">Turn on</button>
    </div>
    <p id="msg"></p>
  </section>

  <section class="card">
    <h2>Images</h2>
    <p id="imgText" style="margin:0 0 12px"></p>
    <div class="row">
      <button id="imgOn" class="primary">Block all images</button>
      <button id="imgOff">Allow images</button>
    </div>
  </section>

  <section class="card">
    <h2>Allowed sites</h2>
    <ul id="allowList"></ul>
    <form data-add="allow"><input placeholder="example.com" required><button>Allow</button></form>
  </section>

  <section class="card">
    <h2>Extra blocked sites</h2>
    <ul id="blockList"></ul>
    <form data-add="block"><input placeholder="example.com" required><button>Block</button></form>
  </section>

  <section class="card">
    <h2>Blocked attempts (last 7 days)</h2>
    <div id="report"></div>
  </section>

  <section class="card">
    <h2>Change password</h2>
    <form id="pwForm">
      <input type="password" id="curPw" placeholder="Current password" autocomplete="current-password" required>
      <input type="password" id="newPw" placeholder="New password (8+ characters)" autocomplete="new-password" required>
      <button>Change</button>
    </form>
  </section>
  <button id="lockBtn">Lock panel</button>
</div>

<script>
var token = null;
function esc(t){return String(t).replace(/[&<>"']/g,function(c){
  return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
function $(id){return document.getElementById(id);}

async function api(method, path, body){
  var opts = {method: method, headers: {"Content-Type": "application/json"}};
  if (token) opts.headers["X-SafeGate-Token"] = token;
  if (body) opts.body = JSON.stringify(body);
  var r = await fetch(path, opts);
  var data = await r.json().catch(function(){return {};});
  if (r.status === 401 && token) { lock(); }
  if (!r.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

function say(text, bad){var m=$("msg");m.textContent=text;m.className=bad?"err":"okmsg";}

async function refreshStatus(){
  try {
    var s = await api("GET","/api/status");
    var pill=$("pill"); pill.className="pill "+s.state;
    pill.textContent = s.state==="active"?"Protected":s.state==="paused"?"Paused":"Turned off";
    $("sBlock").textContent = s.blocklist_size.toLocaleString();
    $("sAllow").textContent = s.allow_count;
    $("imgText").textContent = !s.images_supported ? "Image blocking isn't available on this system."
      : s.images ? "All images are blocked in Chrome, Edge and Brave. Sites on your allowed list can still show images."
      : "Images are shown normally. Strict mode hides every image in Chrome, Edge and Brave.";
    $("stateText").textContent = s.state==="active" ? "Your filter is on and working."
      : s.state==="paused" ? "Paused - protection returns automatically in about "+s.minutes_left+" min."
      : "Protection is turned off until you turn it back on.";
  } catch(e){
    var p=$("pill"); p.className="pill offline"; p.textContent="Offline";
  }
}

function listHTML(items, kind){
  if(!items.length) return '<li class="empty">None</li>';
  return items.map(function(d){
    return '<li><span>'+esc(d)+'</span><button data-rm="'+kind+'" data-d="'+esc(d)+'">Remove</button></li>';
  }).join("");
}

async function refreshAdmin(){
  var l = await api("GET","/api/lists");
  $("allowList").innerHTML = listHTML(l.allow,"unallow");
  $("blockList").innerHTML = listHTML(l.block,"unblock");
  var r = await api("GET","/api/report?days=7");
  if(!r.total){ $("report").innerHTML='<span class="empty">Nothing blocked in the last 7 days.</span>'; return; }
  $("report").innerHTML = "<p style='margin:0 0 8px'>"+r.total+" blocked attempt(s)</p><table>"+
    r.top.map(function(x){return "<tr><td>"+x[1]+"</td><td>"+esc(x[0])+"</td></tr>";}).join("")+"</table>";
}

function unlock(t){token=t;try{sessionStorage.setItem("sgt",t);}catch(e){}
  $("loginCard").hidden=true;$("admin").hidden=false;refreshAdmin().catch(function(){});}
function lock(){token=null;try{sessionStorage.removeItem("sgt");}catch(e){}
  $("loginCard").hidden=false;$("admin").hidden=true;$("pw").value="";}

async function act(path, body){
  try{var r=await api("POST",path,body);say(r.message,false);await refreshStatus();await refreshAdmin();return true;}
  catch(e){say(e.message,true);return false;}
}

$("loginForm").addEventListener("submit", async function(e){
  e.preventDefault(); $("loginErr").textContent="";
  try{var r=await api("POST","/api/login",{password:$("pw").value});unlock(r.token);}
  catch(err){$("loginErr").textContent=err.message;}
  $("pw").value="";
});
document.addEventListener("click", function(e){
  var b=e.target.closest("button"); if(!b) return;
  if(b.dataset.pause!==undefined) act("/api/pause",{minutes:parseInt(b.dataset.pause,10)});
  if(b.dataset.rm) act("/api/"+b.dataset.rm,{domain:b.dataset.d});
  if(b.id==="enableBtn") act("/api/enable",{});
  if(b.id==="imgOn") act("/api/images",{enabled:true});
  if(b.id==="imgOff") act("/api/images",{enabled:false});
  if(b.id==="lockBtn") lock();
});
document.querySelectorAll("form[data-add]").forEach(function(f){
  f.addEventListener("submit", async function(e){
    e.preventDefault(); var inp=f.querySelector("input");
    if(await act("/api/"+f.dataset.add,{domain:inp.value})) inp.value="";
  });
});
$("pwForm").addEventListener("submit", async function(e){
  e.preventDefault();
  if(await act("/api/password",{current:$("curPw").value,new:$("newPw").value})){
    $("curPw").value="";$("newPw").value="";}
});

try{var saved=sessionStorage.getItem("sgt");if(saved)unlock(saved);}catch(e){}
refreshStatus(); setInterval(refreshStatus, 10000);
</script></main></body></html>
"""


def read_report_top(days, limit=15):
    total, _per_day, per_domain = read_report(days)
    return {"total": total, "top": per_domain.most_common(limit)}


def panel_status():
    cfg = CONFIG.get()
    now = time.time()
    if not cfg["enabled"]:
        state, mins = "disabled", 0
    elif cfg["paused_until"] > now:
        state, mins = "paused", int((cfg["paused_until"] - now) / 60) + 1
    else:
        state, mins = "active", 0
    return {"version": VERSION, "state": state, "minutes_left": mins,
            "blocklist_size": FILTER.size() + len(BUILTIN_BLOCK),
            "allow_count": len(cfg["allow"]), "block_count": len(cfg["block"]),
            "images": bool(cfg.get("block_images")), "images_supported": images_supported()}


class PanelHandler(http.server.BaseHTTPRequestHandler):
    server_version = "SafeGate"

    def log_message(self, *args):          # keep the console quiet
        pass

    # -- safety checks ------------------------------------------------------
    def _origin_ok(self):
        """Only accept requests addressed to localhost (blocks DNS-rebinding
        and cross-site requests from other web pages)."""
        good_hosts = (f"127.0.0.1:{WEB_PORT}", f"localhost:{WEB_PORT}")
        if (self.headers.get("Host") or "").lower() not in good_hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin.lower() in tuple("http://" + h for h in good_hosts)

    def _authed(self):
        tok = self.headers.get("X-SafeGate-Token", "")
        exp = _sessions.get(tok)
        if exp and exp > time.time():
            return True
        _sessions.pop(tok, None)
        return False

    def _send(self, code, payload, ctype="application/json; charset=utf-8"):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload)
        raw = payload.encode("utf-8") if isinstance(payload, str) else payload
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    # -- GET ----------------------------------------------------------------
    def do_GET(self):
        if not self._origin_ok():
            return self._send(403, {"error": "Forbidden."})
        url = urllib.parse.urlparse(self.path)
        if url.path == "/":
            return self._send(200, PANEL_HTML, "text/html; charset=utf-8")
        if url.path == "/api/status":
            return self._send(200, panel_status())
        if url.path in ("/api/lists", "/api/report"):
            if not self._authed():
                return self._send(401, {"error": "Please unlock the panel."})
            if url.path == "/api/lists":
                cfg = CONFIG.get()
                return self._send(200, {"allow": sorted(cfg["allow"]), "block": sorted(cfg["block"])})
            try:
                days = int(urllib.parse.parse_qs(url.query).get("days", ["7"])[0])
            except ValueError:
                days = 7
            return self._send(200, read_report_top(max(1, min(days, 365))))
        self._send(404, {"error": "Not found."})

    # -- POST ---------------------------------------------------------------
    def do_POST(self):
        if not self._origin_ok():
            return self._send(403, {"error": "Forbidden."})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(n, 10_000)) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, OSError):
            return self._send(400, {"error": "Bad request."})
        path = urllib.parse.urlparse(self.path).path
        with _cfg_lock:
            cfg = load_config()
            if path == "/api/login":
                if not cfg["password_hash"]:
                    return self._send(400, {"error": "SafeGate isn't set up yet."})
                ok, err = verify_password(cfg, str(body.get("password", "")))
                if not ok:
                    return self._send(401, {"error": err})
                token = secrets.token_urlsafe(24)
                _sessions[token] = time.time() + SESSION_SECONDS
                return self._send(200, {"token": token})
            if not self._authed():
                return self._send(401, {"error": "Please unlock the panel."})
            try:
                message = self._act(path, body, cfg)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            CONFIG._checked = 0          # make the filter + panel see the change at once
        self._send(200, {"ok": True, "message": message})

    def _act(self, path, body, cfg):
        if path == "/api/pause":
            try:
                minutes = int(body.get("minutes", 0))
            except (TypeError, ValueError):
                raise ValueError("Minutes must be a number.")
            if not 0 <= minutes <= 1440:
                raise ValueError("Pause between 1 and 1440 minutes, or 0 to turn off.")
            if minutes:
                cfg["enabled"], cfg["paused_until"] = True, time.time() + minutes * 60
                message = f"Protection paused for {minutes} minute(s)."
            else:
                cfg["enabled"] = False
                message = "Protection turned off."
        elif path == "/api/enable":
            cfg["enabled"], cfg["paused_until"] = True, 0
            message = "Protection is on."
        elif path in ("/api/allow", "/api/unallow", "/api/block", "/api/unblock"):
            name = path.rsplit("/", 1)[-1]
            key = "allow" if name.endswith("allow") else "block"
            add = not name.startswith("un")
            domain = parse_domain(str(body.get("domain", "")))
            if add and domain not in cfg[key]:
                cfg[key].append(domain)
            elif not add and domain in cfg[key]:
                cfg[key].remove(domain)
            message = f"{'Added' if add else 'Removed'} {domain}."
        elif path == "/api/images":
            if not images_supported():
                raise ValueError("Image blocking isn't available on this operating system yet.")
            cfg["block_images"] = bool(body.get("enabled"))
            message = ("All images are now blocked. Restart your browser to see the change."
                       if cfg["block_images"] else
                       "Images are allowed again. Restart your browser to see the change.")
        elif path == "/api/password":
            ok, err = verify_password(cfg, str(body.get("current", "")))
            if not ok:
                raise ValueError(err)
            new = str(body.get("new", ""))
            if len(new) < 8:
                raise ValueError("New password must be at least 8 characters.")
            set_password(cfg, new)
            message = "Password changed."
        else:
            raise ValueError("Unknown action.")
        save_config(cfg)
        sync_image_policy(cfg)
        return message


def start_panel():
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", WEB_PORT), PanelHandler)
    except OSError as e:
        print(f"SafeGate: control panel unavailable on port {WEB_PORT} ({e})", file=sys.stderr)
        return None
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def cmd_run(args):
    """The long-running filter (started by the OS service)."""
    os.makedirs(HOME, exist_ok=True)
    servers = start_servers()
    panel = start_panel()
    if panel:
        servers.append(panel)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):
            pass
    print(f"SafeGate {VERSION} filtering on 127.0.0.1:{PORT}; "
          f"panel at http://localhost:{WEB_PORT}", flush=True)
    last_dns = last_img = 0.0
    while not stop.is_set():
        now = time.time()
        if not args.no_dns and now - last_dns >= 60:
            last_dns = now
            try:
                apply_dns()                 # watchdog: undo manual DNS changes
            except Exception as e:
                print(f"watchdog error: {e}", file=sys.stderr)
        if not args.no_dns and now - last_img >= 15:
            last_img = now
            sync_image_policy()             # watchdog: keep the image policy in place
        stop.wait(2)
    for s in servers:
        s.shutdown()


def cmd_setup(args):
    require_admin()
    check_environment()
    if load_config()["password_hash"]:
        die("SafeGate is already set up. Uninstall it first to start over.")
    print("SafeGate setup\n"
          "Tip: choose a password you do NOT know well - ideally one an accountability\n"
          "partner or parent sets and keeps.\n")
    ok = install_everything(prompt_new_password(), skip_blocklist=args.skip_blocklist)
    print("\nSafeGate is", "ACTIVE." if ok else
          "installed but not responding yet - run 'status' in a moment.")
    print(f"\nControl panel:  http://localhost:{WEB_PORT}"
          + ("   (shortcut added to your desktop)" if SYSTEM == "Windows" else ""))


def cmd_status(args):
    print(f"SafeGate {VERSION}")
    try:
        cfg = load_config()
    except PermissionError:
        cfg = None
        print("  (run as administrator for full details)")
    print("  Filter responding :", "yes" if self_test() else "NO")
    print(f"  Control panel     : http://localhost:{WEB_PORT}")
    if cfg:
        if not cfg["enabled"]:
            state = "DISABLED (until you run 'enable')"
        elif cfg["paused_until"] > time.time():
            mins = int((cfg["paused_until"] - time.time()) / 60) + 1
            state = f"PAUSED (~{mins} min left)"
        else:
            state = "ACTIVE"
        print("  Protection        :", state)
        print("  Block-list entries:", f"{FILTER.size() + len(BUILTIN_BLOCK):,}")
        print("  Allow-listed sites:", len(cfg["allow"]))
        print("  Custom blocks     :", len(cfg["block"]))


def cmd_disable(args):
    cfg = require_password()
    if args.minutes:
        cfg["paused_until"] = time.time() + args.minutes * 60
        print(f"Protection paused for {args.minutes} minute(s).")
    else:
        cfg["enabled"] = False
        print("Protection disabled. Run 'enable' to turn it back on.")
    save_config(cfg)


def cmd_enable(args):
    require_admin()
    cfg = load_config()
    cfg["enabled"], cfg["paused_until"] = True, 0
    save_config(cfg)
    print("Protection is ON.")


def _edit_list(key, domain, add, password):
    cfg = require_password() if password else (require_admin() or load_config())
    d = norm_domain(domain)
    lst = cfg[key]
    if add and d not in lst:
        lst.append(d)
    if not add and d in lst:
        lst.remove(d)
    save_config(cfg)
    print(f"{'Added' if add else 'Removed'} {d} ({key}-list).")


def cmd_allow(a):   _edit_list("allow", a.domain, True, True)
def cmd_unallow(a): _edit_list("allow", a.domain, False, True)
def cmd_block(a):   _edit_list("block", a.domain, True, False)
def cmd_unblock(a): _edit_list("block", a.domain, False, True)


def cmd_test(args):
    d = norm_domain(args.domain)
    reason = FILTER.check(d)
    print(f"{d}: " + (f"BLOCKED ({reason})" if reason and reason != "canary"
                      else "allowed by SafeGate's own rules "
                           "(CleanBrowsing may still block it)"))


def read_report(days):
    """Return (total, per_day Counter, per_domain Counter) for the last N days."""
    cutoff = datetime.now() - timedelta(days=days)
    per_domain, per_day = collections.Counter(), collections.Counter()
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    ts, name, _reason = line.rstrip("\n").split("\t")
                    when = datetime.fromisoformat(ts)
                except ValueError:
                    continue
                if when >= cutoff:
                    per_domain[name] += 1
                    per_day[when.date().isoformat()] += 1
    except FileNotFoundError:
        pass
    return sum(per_domain.values()), per_day, per_domain


def cmd_report(args):
    require_admin()
    total, per_day, per_domain = read_report(args.days)
    print(f"Blocked attempts in the last {args.days} day(s): {total}")
    if total:
        print("\nBy day:")
        for day in sorted(per_day):
            print(f"  {day}  {per_day[day]}")
        print("\nTop blocked sites:")
        for name, n in per_domain.most_common(25):
            print(f"  {n:>4}  {name}")


def cmd_images(args):
    if args.mode == "status":
        cfg = load_config()
        covered, other = detect_browsers()
        print("Image blocking :", "ON" if cfg["block_images"] else "off")
        print("Covered browsers found:", ", ".join(covered) or "none")
        if other:
            print("NOT covered (no image policy exists):", ", ".join(other))
        return
    if not images_supported():
        die("image blocking isn't available on this operating system yet.")
    if args.mode == "on":
        require_admin()
        cfg = load_config()
        cfg["block_images"] = True
    else:
        cfg = require_password()
        cfg["block_images"] = False
    save_config(cfg)
    sync_image_policy(cfg)
    print("All images are now blocked." if cfg["block_images"] else "Images are allowed again.")
    print("Restart your browser to see the change.")


def cmd_panel(args):
    url = f"http://localhost:{WEB_PORT}"
    print("Opening", url)
    webbrowser.open(url)


def cmd_update_blocklist(args):
    require_admin()
    print("Downloading block-list...")
    update_blocklist()


def cmd_change_password(args):
    cfg = require_password("Current password: ")
    set_password(cfg, prompt_new_password())
    save_config(cfg)
    print("Password changed.")


def cmd_uninstall(args):
    require_password()
    uninstall_everything()
    print("SafeGate has been removed and your original settings restored.")


def build_parser():
    p = argparse.ArgumentParser(prog="safegate", description="SafeGate content filter")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("run", help="run the filter (used by the service)")
    s.add_argument("--no-dns", action="store_true", help="don't touch system DNS or browser settings")
    s.set_defaults(fn=cmd_run)

    s = sub.add_parser("setup", help="first-time install")
    s.add_argument("--skip-blocklist", action="store_true")
    s.set_defaults(fn=cmd_setup)

    sub.add_parser("status").set_defaults(fn=cmd_status)

    s = sub.add_parser("disable", help="pause or disable protection (password)")
    s.add_argument("-m", "--minutes", type=int, help="pause for N minutes")
    s.set_defaults(fn=cmd_disable)

    sub.add_parser("enable").set_defaults(fn=cmd_enable)
    sub.add_parser("panel", help="open the web control panel").set_defaults(fn=cmd_panel)
    s = sub.add_parser("images", help="block all images in browsers (strict mode)")
    s.add_argument("mode", choices=["on", "off", "status"])
    s.set_defaults(fn=cmd_images)

    for name, fn, help_ in (("allow", cmd_allow, "allow-list a site (password)"),
                            ("unallow", cmd_unallow, "remove from allow-list (password)"),
                            ("block", cmd_block, "block a site"),
                            ("unblock", cmd_unblock, "remove a custom block (password)"),
                            ("test", cmd_test, "check how a site is treated")):
        s = sub.add_parser(name, help=help_)
        s.add_argument("domain")
        s.set_defaults(fn=fn)

    s = sub.add_parser("report", help="show blocked attempts")
    s.add_argument("-d", "--days", type=int, default=7)
    s.set_defaults(fn=cmd_report)

    sub.add_parser("update-blocklist").set_defaults(fn=cmd_update_blocklist)
    sub.add_parser("change-password").set_defaults(fn=cmd_change_password)
    sub.add_parser("uninstall").set_defaults(fn=cmd_uninstall)
    return p


def main():
    args = build_parser().parse_args()
    try:
        args.fn(args)
    except KeyboardInterrupt:
        print()
    except SafeGateError as e:
        print(f"SafeGate: {e}", file=sys.stderr)
        sys.exit(1)
    except PermissionError as e:
        print(f"SafeGate: permission denied ({e}). Run as administrator/root.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
