"""Operator gate (D-029): only signed-in SektoNova operators can reach a customer.

Flow
1. An operator signs in on the operator page (password + TOTP) and asks to connect to a customer ID.
2. The page creates a one-time connect code (random, CODE_TTL_SEC, bound to that customer ID) and opens
   sektonovaconnect://connect/<id>?password=<code> on the operator's PC. RustDesk sends it as the connection
   password: h2 = sha256(sha256(code + salt) + challenge), salt and challenge chosen by the customer PC.
3. The customer PC posts {id, salt, challenge, hash=b64(h2), peer_id, nonce} to /api/sektora/verify. The code
   never reaches the customer; the server recomputes h2 for the customer's active codes.
4. The answer is Ed25519-signed (libsodium combined format: signature || message) so the customer PC, which
   has the region's public key compiled in, cannot be fooled by a forged "ok" over plain HTTP.

The operator page binds to 127.0.0.1 only: until the region server has a domain and TLS, operators reach it
through an SSH tunnel (ssh -L 21120:127.0.0.1:21120 ...).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import struct
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlencode, urlparse

ID_RE = re.compile(r"^[0-9]{6,12}$")
USER_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
CODE_TTL_SEC = 10 * 60
REFUSAL_SLACK_SEC = 30
SESSION_TTL_SEC = 8 * 3600
MAX_LOGIN_FAILURES = 5
LOCK_SEC = 15 * 60
TOTP_STEP = 30
COOKIE = "sc_operator"

SCHEMA = """
CREATE TABLE IF NOT EXISTS op_accounts (
  username TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  pw_salt BLOB NOT NULL,
  pw_hash BLOB NOT NULL,
  totp_secret TEXT NOT NULL,
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS op_sessions (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS connect_codes (
  code TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  username TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS connect_codes_device ON connect_codes (device_id, expires_at);
CREATE TABLE IF NOT EXISTS gate_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  device_id TEXT NOT NULL,
  peer_id TEXT,
  username TEXT,
  ok INTEGER NOT NULL,
  sender_ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS gate_checks_device ON gate_checks (device_id, at);
"""


class GateError(Exception):
    """Invalid input; the caller answers 400."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init(db: sqlite3.Connection) -> None:
    db.executescript(SCHEMA)


# --- signing key -------------------------------------------------------------------------------------------

def load_or_create_key(path: str):
    """Ed25519 private key from `path` (raw 32 bytes, mode 0600); created on first start."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if os.path.exists(path):
        with open(path, "rb") as f:
            raw = f.read()
        if len(raw) != 32:
            raise SystemExit(f"{path}: expected a 32-byte Ed25519 private key")
        return Ed25519PrivateKey.from_private_bytes(raw)
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
    return key


def public_key_b64(key) -> str:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def signed(key, message: dict) -> bytes:
    """base64(signature || message), the libsodium crypto_sign combined format the client verifies."""
    msg = json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
    return base64.b64encode(key.sign(msg) + msg)


# --- passwords and TOTP --------------------------------------------------------------------------------------

def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)


def totp_at(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_match(secret_b32: str, code: str, last_step: int, now: float) -> int | None:
    """Matching time step (window +-1) newer than last_step, else None (no reuse of a code)."""
    if not re.fullmatch(r"[0-9]{6}", code or ""):
        return None
    current = int(now // TOTP_STEP)
    for step in (current - 1, current, current + 1):
        if step > last_step and hmac.compare_digest(totp_at(secret_b32, step), code):
            return step
    return None


def add_account(db: sqlite3.Connection, username: str, display_name: str, password: str) -> str:
    """Creates an operator; returns the TOTP secret (base32) to put into the authenticator app."""
    if not USER_RE.match(username):
        raise GateError("username: 3-32 chars of a-z 0-9 . _ -")
    if not display_name.strip():
        raise GateError("display name required")
    if len(password) < 12:
        raise GateError("password: at least 12 characters")
    salt = secrets.token_bytes(16)
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    db.execute(
        "INSERT INTO op_accounts (username, display_name, pw_salt, pw_hash, totp_secret, created_at) "
        "VALUES (?,?,?,?,?,?)",
        (username, display_name.strip(), salt, hash_password(password, salt), secret, now_iso()),
    )
    db.commit()
    return secret


def otpauth_uri(username: str, secret: str) -> str:
    return f"otpauth://totp/SektoNovaConnect:{username}?" + urlencode({"secret": secret, "issuer": "SektoNova Connect"})


def login(db: sqlite3.Connection, username: str, password: str, totp: str, now: float | None = None) -> str | None:
    """New session token on success, None otherwise. Locks the account after MAX_LOGIN_FAILURES."""
    now = time.time() if now is None else now
    row = db.execute(
        "SELECT pw_salt, pw_hash, totp_secret, totp_last_step, failures, locked_until, disabled "
        "FROM op_accounts WHERE username = ?", (username,)).fetchone()
    if row is None:
        hash_password(password, b"0" * 16)  # same work as a real check: no username probing by timing
        return None
    salt, pw_hash, secret, last_step, failures, locked_until, disabled = row
    if disabled or locked_until > now:
        return None
    step = totp_match(secret, totp, last_step, now)
    if not hmac.compare_digest(hash_password(password, salt), pw_hash) or step is None:
        failures += 1
        lock = now + LOCK_SEC if failures >= MAX_LOGIN_FAILURES else 0
        db.execute("UPDATE op_accounts SET failures = ?, locked_until = ? WHERE username = ?",
                   (0 if lock else failures, lock, username))
        db.commit()
        return None
    token = secrets.token_urlsafe(32)
    db.execute("UPDATE op_accounts SET failures = 0, totp_last_step = ? WHERE username = ?", (step, username))
    db.execute("INSERT INTO op_sessions VALUES (?,?,?)", (_token_hash(token), username, now + SESSION_TTL_SEC))
    db.commit()
    return token


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def session_user(db: sqlite3.Connection, token: str | None, now: float | None = None) -> str | None:
    if not token:
        return None
    now = time.time() if now is None else now
    row = db.execute(
        "SELECT s.username FROM op_sessions s JOIN op_accounts a ON a.username = s.username "
        "WHERE s.token_hash = ? AND s.expires_at > ? AND a.disabled = 0", (_token_hash(token), now)).fetchone()
    return row[0] if row else None


def logout(db: sqlite3.Connection, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM op_sessions WHERE token_hash = ?", (_token_hash(token),))
        db.commit()


# --- connect codes and verification --------------------------------------------------------------------------

def create_code(db: sqlite3.Connection, username: str, device_id: str, now: float | None = None) -> str:
    if not ID_RE.match(device_id):
        raise GateError("customer ID: 6-12 digits")
    now = time.time() if now is None else now
    code = secrets.token_hex(16)
    db.execute("INSERT INTO connect_codes VALUES (?,?,?,?,?)",
               (code, device_id, username, now_iso(), now + CODE_TTL_SEC))
    db.commit()
    return code


def client_hash(code: str, salt: str, challenge: str) -> bytes:
    """What the operator's RustDesk sends (client.rs: sha256(sha256(password + salt) + challenge))."""
    h1 = hashlib.sha256(code.encode() + salt.encode()).digest()
    return hashlib.sha256(h1 + challenge.encode()).digest()


def verify(db: sqlite3.Connection, key, body: dict, sender_ip: str, now: float | None = None) -> bytes:
    """Signed verdict for a customer PC's incoming connection. Raises GateError on malformed input."""
    now = time.time() if now is None else now
    device_id, salt, challenge = body.get("id"), body.get("salt"), body.get("challenge")
    nonce, peer_id = body.get("nonce"), body.get("peer_id", "")
    if not isinstance(device_id, str) or not ID_RE.match(device_id):
        raise GateError("invalid id")
    for name, v, limit in (("salt", salt, 64), ("challenge", challenge, 64), ("nonce", nonce, 64)):
        if not isinstance(v, str) or not v or len(v) > limit:
            raise GateError(f"invalid {name}")
    if not isinstance(peer_id, str) or len(peer_id) > 32:
        raise GateError("invalid peer_id")
    try:
        sent = base64.b64decode(body.get("hash") or "", validate=True)
    except (ValueError, TypeError) as exc:
        raise GateError("invalid hash") from exc
    username = None
    if len(sent) == 32:
        rows = db.execute("SELECT code, username FROM connect_codes WHERE device_id = ? AND expires_at > ?",
                          (device_id, now)).fetchall()
        for code, user in rows:
            if hmac.compare_digest(client_hash(code, salt, challenge), sent):
                username = user
                break
    display = None
    if username:
        row = db.execute("SELECT display_name FROM op_accounts WHERE username = ? AND disabled = 0",
                         (username,)).fetchone()
        display = row[0] if row else None
    ok = display is not None
    db.execute("INSERT INTO gate_checks (at, device_id, peer_id, username, ok, sender_ip) VALUES (?,?,?,?,?,?)",
               (now_iso(), device_id, peer_id, username if ok else None, int(ok), sender_ip))
    db.commit()
    return signed(key, {"v": 1, "id": device_id, "challenge": challenge, "nonce": nonce, "ok": ok,
                        "operator": display or ""})


def operator_for(db: sqlite3.Connection, device_id: str, peer_id: str | None, start: str, end: str | None) -> str | None:
    """Display name of the operator whose code opened a session (latest ok check up to the session end)."""
    if not peer_id:
        return None
    row = db.execute(
        "SELECT a.display_name FROM gate_checks g JOIN op_accounts a ON a.username = g.username "
        "WHERE g.device_id = ? AND g.peer_id = ? AND g.ok = 1 AND g.at >= ? AND g.at <= ? "
        "ORDER BY g.at DESC LIMIT 1",
        (device_id, peer_id, _minus(start, CODE_TTL_SEC), end or "9999")).fetchone()
    return row[0] if row else None


def refused_in(db: sqlite3.Connection, device_id: str, start: str, end: str | None) -> bool:
    """Whether the gate refused a connection to this PC while a session without an operator was open.

    The customer PC posts the session's 'new' event and the gate check independently, so a check up to
    REFUSAL_SLACK_SEC before the recorded start still belongs to the session. The latest check in that window
    decides, so an earlier refused attempt does not mislabel the next request that the customer left unanswered."""
    row = db.execute(
        "SELECT ok FROM gate_checks WHERE device_id = ? AND at >= ? AND at <= ? ORDER BY at DESC, id DESC LIMIT 1",
        (device_id, _minus(start, REFUSAL_SLACK_SEC), end or "9999")).fetchone()
    return row is not None and row[0] == 0


def _minus(iso: str, seconds: int) -> str:
    return (datetime.fromisoformat(iso) - timedelta(seconds=seconds)).isoformat(timespec="seconds")


def purge(db: sqlite3.Connection, retention_days: int, now: float | None = None) -> int:
    now = time.time() if now is None else now
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="seconds")
    n = db.execute("DELETE FROM connect_codes WHERE expires_at <= ?", (now,)).rowcount
    n += db.execute("DELETE FROM op_sessions WHERE expires_at <= ?", (now,)).rowcount
    n += db.execute("DELETE FROM gate_checks WHERE at < ?", (cutoff,)).rowcount
    db.commit()
    return n


# --- operator page (127.0.0.1 only) --------------------------------------------------------------------------

PAGE = """<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>SektoNova Connect Operatör</title>
<style>body{{font-family:system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem;color:#111}}
label{{display:block;margin:.8rem 0 .2rem}}input{{width:100%;padding:.5rem;font-size:1rem;box-sizing:border-box}}
button{{margin-top:1rem;padding:.6rem 1.2rem;font-size:1rem}}.err{{color:#b00020}}.muted{{color:#555}}</style>
</head><body><h1>SektoNova Connect</h1>{body}</body></html>"""


def _form_login(error: str = "", next_id: str = "") -> str:
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return f"""{err}<form method="post" action="/login">
<input type="hidden" name="next_id" value="{html.escape(next_id)}">
<label for="u">Kullanıcı adı</label><input id="u" name="username" autocomplete="username" required>
<label for="p">Şifre</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<label for="t">Doğrulama kodu (6 haneli)</label><input id="t" name="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{{6}}" required>
<button type="submit">Giriş</button></form>"""


def _form_connect(display: str, device_id: str = "", error: str = "") -> str:
    err = f'<p class="err">{html.escape(error)}</p>' if error else ""
    return f"""<p class="muted">Giriş yapan: {html.escape(display)}</p>{err}
<form method="post" action="/connect"><label for="id">Müşteri Kimliği</label>
<input id="id" name="id" inputmode="numeric" pattern="[0-9]{{6,12}}" value="{html.escape(device_id)}" required>
<button type="submit">Bağlan</button></form>
<form method="post" action="/logout"><button type="submit">Çıkış</button></form>"""


def _page_open(device_id: str, code: str) -> str:
    link = f"sektonovaconnect://connect/{device_id}?" + urlencode({"password": code})
    return f"""<p>{html.escape(device_id)} numaralı müşteriye bağlanılıyor. Kod 10 dakika geçerlidir.</p>
<p><a href="{html.escape(link)}" id="open">SektoNova Connect'i aç</a></p>
<script>location.href=document.getElementById('open').href;</script>
<p><a href="/">Geri</a></p>"""


class OperatorHandler(BaseHTTPRequestHandler):
    db: sqlite3.Connection
    lock = None  # threading.Lock shared with the audit handler (set by the server factory)

    def _send(self, status: int, body: str = "", headers: dict | None = None) -> None:
        data = PAGE.format(body=body).encode() if body else b""
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        # same-origin, not no-referrer: under no-referrer browsers send "Origin: null" with form posts and
        # _same_origin refuses every login. same-origin still keeps the page URL from the sektonovaconnect:// link.
        self.send_header("Referrer-Policy", "same-origin")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _token(self) -> str | None:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                return value
        return None

    def _user(self) -> tuple[str, str] | None:
        with self.lock:
            user = session_user(self.db, self._token())
            if not user:
                return None
            row = self.db.execute("SELECT display_name FROM op_accounts WHERE username = ?", (user,)).fetchone()
        return (user, row[0]) if row else None

    def _form(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length < 0 or length > 4096:
            raise GateError("form too large")
        data = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        return {k: v[0] for k, v in data.items()}

    def _same_origin(self) -> bool:
        # CSRF: forms are posted by this page only (SameSite=Strict cookie + Origin check)
        origin = self.headers.get("Origin")
        return origin is None or urlparse(origin).netloc == self.headers.get("Host", "")

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        if url.path != "/":
            return self._send(404, "<p>Bulunamadı.</p>")
        device_id = parse_qs(url.query).get("id", [""])[0]
        device_id = device_id if ID_RE.match(device_id) else ""
        user = self._user()
        if not user:
            return self._send(200, _form_login(next_id=device_id))
        self._send(200, _form_connect(user[1], device_id))

    def do_POST(self) -> None:  # noqa: N802
        try:
            form = self._form()
        except (GateError, ValueError):
            return self._send(400, "<p>Geçersiz istek.</p>")
        if not self._same_origin():
            return self._send(403, "<p>Geçersiz istek.</p>")
        path = urlparse(self.path).path
        if path == "/login":
            with self.lock:
                token = login(self.db, form.get("username", ""), form.get("password", ""), form.get("totp", ""))
            next_id = form.get("next_id", "")
            if not token:
                return self._send(200, _form_login("Giriş başarısız.", next_id))
            cookie = f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL_SEC}"
            target = "/?" + urlencode({"id": next_id}) if ID_RE.match(next_id) else "/"
            return self._send(303, "", {"Set-Cookie": cookie, "Location": target})
        if path == "/logout":
            with self.lock:
                logout(self.db, self._token())
            return self._send(303, "", {"Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/", "Location": "/"})
        if path == "/connect":
            user = self._user()
            if not user:
                return self._send(303, "", {"Location": "/"})
            device_id = form.get("id", "").strip()
            try:
                with self.lock:
                    code = create_code(self.db, user[0], device_id)
            except GateError as exc:
                return self._send(200, _form_connect(user[1], device_id, str(exc)))
            return self._send(200, _page_open(device_id, code))
        self._send(404, "<p>Bulunamadı.</p>")

    def log_message(self, fmt: str, *args) -> None:  # no form bodies, no cookies in the log
        import sys
        sys.stderr.write(f"{now_iso()} operator-page {self.client_address[0]} {fmt % args}\n")
