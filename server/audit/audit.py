"""SektoNovaConnect session audit log (D-027).

The customer-side RustDesk client already reports every session to `<api-server>/api/audit/conn` and every
file transfer to `<api-server>/api/audit/file` (rustdesk src/server/connection.rs post_conn_audit /
post_file_audit), and login alarms (too many wrong attempts; the staff build's lockout, D-031) to
`<api-server>/api/audit/alarm` (post_alarm_audit). This service stores those reports in SQLite so we can answer: which operator connected to
which customer, when, for how long, and which files were transferred.

Protocol (read from the client source, RustDesk 1.5.1):
- success = HTTP 2xx with an EMPTY body; any other answer makes the client retry for up to 120 s;
- every record carries a unique `nonce`; a retried record must not be stored twice.
Other client calls (/api/heartbeat, /api/sysinfo, ...) get 404 and their bodies are never stored: we keep
no device inventory (data minimisation).

Operators: the client only knows the connecting PC's SektoNovaConnect ID and local name. The operator registry
maps a support PC's ID to a person; a session from an unregistered PC is reported as such.

Usage (Python >= 3.11; the gate needs the cryptography package, see requirements.txt):
    python audit.py serve [--host H] [--port P]       needs AUDIT_DB and AUDIT_RETENTION_DAYS
    python audit.py operator add <peer_id> <name> | operator remove <peer_id> | operator list
    python audit.py report [--since YYYY-MM-DD] [--device ID]
    python audit.py purge
    python audit.py account add <username> <display name> | account disable <username> | account list
    python audit.py gate-pubkey
Operator gate (D-029, gate.py): /api/sektora/verify on the public port, operator page on 127.0.0.1:21120.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import gate

MAX_BODY = 64 * 1024
ID_RE = re.compile(r"^[0-9]{6,12}$")
NONCE_RE = re.compile(r"^[0-9a-fA-F-]{8,64}$")
PURGE_EVERY_SEC = 6 * 3600

SCHEMA = """
CREATE TABLE IF NOT EXISTS conn_events (
  nonce TEXT PRIMARY KEY,
  received_at TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_uuid TEXT NOT NULL,
  conn_id INTEGER NOT NULL,
  action TEXT,
  peer_id TEXT,
  peer_name TEXT,
  conn_type INTEGER,
  ip TEXT,
  sender_ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS conn_events_device ON conn_events (device_uuid, conn_id, received_at);
CREATE TABLE IF NOT EXISTS file_events (
  nonce TEXT PRIMARY KEY,
  received_at TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_uuid TEXT NOT NULL,
  conn_id INTEGER NOT NULL,
  peer_id TEXT,
  peer_name TEXT,
  type INTEGER,
  path TEXT,
  num INTEGER,
  files TEXT NOT NULL,
  sender_ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS file_events_device ON file_events (device_uuid, conn_id, received_at);
CREATE TABLE IF NOT EXISTS alarm_events (
  nonce TEXT PRIMARY KEY,
  received_at TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_uuid TEXT NOT NULL,
  conn_id INTEGER NOT NULL,
  typ INTEGER,
  ip TEXT,
  peer_id TEXT,
  peer_name TEXT,
  sender_ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alarm_events_at ON alarm_events (received_at);
CREATE TABLE IF NOT EXISTS operators (
  peer_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  added_at TEXT NOT NULL
);
"""


class Rejected(Exception):
    """A record that can never be stored (client gets 400 and stops retrying)."""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=30, check_same_thread=False)
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    gate.init(db)
    # records stored before only file names were kept (2026-11-15) still hold full paths
    rows = db.execute("SELECT nonce, path FROM file_events WHERE path LIKE '%/%' OR path LIKE '%\\%'").fetchall()
    for nonce, path in rows:
        db.execute("UPDATE file_events SET path = ? WHERE nonce = ?", (_file_name(path), nonce))
    db.commit()
    return db


def _text(v: object, limit: int) -> str | None:
    if v is None:
        return None
    if not isinstance(v, str):
        raise Rejected("expected a string")
    return v[:limit]


def _int(v: object) -> int | None:
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise Rejected("expected an integer")
    return v


def _common(body: dict) -> tuple[str, str, str, int]:
    nonce = body.get("nonce")
    if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
        raise Rejected("missing or invalid nonce")
    device_id = body.get("id")
    if not isinstance(device_id, str) or not ID_RE.match(device_id):
        raise Rejected("missing or invalid id")
    device_uuid = _text(body.get("uuid"), 128)
    if not device_uuid:
        raise Rejected("missing uuid")
    conn_id = _int(body.get("conn_id"))
    if conn_id is None:
        raise Rejected("missing conn_id")
    return nonce, device_id, device_uuid, conn_id


def store_conn(db: sqlite3.Connection, body: dict, sender_ip: str) -> None:
    nonce, device_id, device_uuid, conn_id = _common(body)
    peer_id = peer_name = None
    peer = body.get("peer")
    if peer is not None:
        # authorised connection: "peer": [id, name] of the connecting (operator) PC
        if not isinstance(peer, list) or len(peer) != 2:
            raise Rejected("invalid peer")
        peer_id, peer_name = _text(peer[0], 32), _text(peer[1], 128)
    db.execute(
        "INSERT OR IGNORE INTO conn_events VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (nonce, now_iso(), device_id, device_uuid, conn_id, _text(body.get("action"), 16), peer_id, peer_name,
         _int(body.get("type")), _text(body.get("ip"), 64), sender_ip),
    )
    db.commit()


def store_file(db: sqlite3.Connection, body: dict, sender_ip: str) -> None:
    nonce, device_id, device_uuid, conn_id = _common(body)
    raw = body.get("info")
    try:
        info = json.loads(raw) if isinstance(raw, str) else {}
    except ValueError as exc:
        raise Rejected("invalid info") from exc
    if not isinstance(info, dict):
        raise Rejected("invalid info")
    files = info.get("files", [])
    if not isinstance(files, list):
        raise Rejected("invalid files")
    files = [[_text(f[0], 512), _int(f[1])] for f in files[:10] if isinstance(f, list) and len(f) == 2]
    db.execute(
        "INSERT OR IGNORE INTO file_events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (nonce, now_iso(), device_id, device_uuid, conn_id, _text(body.get("peer_id"), 32),
         _text(info.get("name"), 128), _int(body.get("type")), _file_name(_text(body.get("path"), 1024)),
         _int(info.get("num")), json.dumps(files, ensure_ascii=False), sender_ip),
    )
    db.commit()


def store_alarm(db: sqlite3.Connection, body: dict, sender_ip: str) -> None:
    nonce, device_id, device_uuid, conn_id = _common(body)
    raw = body.get("info")
    try:
        info = json.loads(raw) if isinstance(raw, str) else {}
    except ValueError as exc:
        raise Rejected("invalid info") from exc
    if not isinstance(info, dict):
        raise Rejected("invalid info")
    # only who tried from where; other info fields are not kept
    db.execute(
        "INSERT OR IGNORE INTO alarm_events VALUES (?,?,?,?,?,?,?,?,?,?)",
        (nonce, now_iso(), device_id, device_uuid, conn_id, _int(body.get("typ")), _text(info.get("ip"), 64),
         _text(info.get("id"), 32), _text(info.get("name"), 128), sender_ip),
    )
    db.commit()


# rustdesk src/server/connection.rs AlarmAuditType (+ the Sektora staff lockout, client/patches/rustdesk.patch)
ALARM_TYPES = {
    0: "IP not on the whitelist", 1: "more than 30 wrong attempts", 2: "more than 6 wrong attempts in a minute",
    6: "too many wrong attempts from one IPv6 network", 7: "terminal login backoff",
    8: "too many terminal logins", 9: "session scope violation", 10: "ID not on the whitelist",
    100: "staff computer locked for 30 minutes after 5 wrong passwords or 2FA codes",
}


def alarms(db: sqlite3.Connection, since: str | None = None, device: str | None = None) -> list[str]:
    q, where, args = "SELECT received_at, device_id, typ, ip, peer_id, peer_name FROM alarm_events", [], []
    if since:
        where.append("received_at >= ?")
        args.append(since)
    if device:
        where.append("device_id = ?")
        args.append(device)
    if where:
        q += " WHERE " + " AND ".join(where)
    return [f"{at}  ALARM  computer {dev}  {ALARM_TYPES.get(typ, f'type {typ}')}  from {ip}  (claims ID {pid} {pname})"
            for at, dev, typ, ip, pid, pname in db.execute(q + " ORDER BY received_at, rowid", args)]


def _file_name(path: str | None) -> str | None:
    """Last part of a transferred path. The full path names the customer's folders (e.g. C:\\Users\\<name>\\...);
    the privacy notice promises only file names and sizes."""
    if path is None:
        return None
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1]


# rustdesk src/server/connection.rs: conn_type of an authorised connection
CONN_TYPES = {0: "remote control", 1: "file transfer", 2: "port forward", 3: "camera", 4: "terminal"}


def purge(db: sqlite3.Connection, retention_days: int) -> int:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat(timespec="seconds")
    n = db.execute("DELETE FROM conn_events WHERE received_at < ?", (cutoff,)).rowcount
    n += db.execute("DELETE FROM file_events WHERE received_at < ?", (cutoff,)).rowcount
    n += db.execute("DELETE FROM alarm_events WHERE received_at < ?", (cutoff,)).rowcount
    db.commit()
    return n


def sessions(db: sqlite3.Connection, since: str | None = None, device: str | None = None) -> list[dict]:
    """Group events into sessions: a 'new' event starts one per (device_uuid, conn_id)."""
    q = ("SELECT received_at, device_id, device_uuid, conn_id, action, peer_id, peer_name, conn_type, ip "
         "FROM conn_events")
    where, args = [], []
    if since:
        where.append("received_at >= ?")
        args.append(since)
    if device:
        where.append("device_id = ?")
        args.append(device)
    if where:
        q += " WHERE " + " AND ".join(where)
    operators = dict(db.execute("SELECT peer_id, name FROM operators"))
    open_: dict[tuple, dict] = {}
    out: list[dict] = []
    rows = db.execute(q + " ORDER BY received_at, rowid", args)
    for at, dev, uuid, cid, action, peer_id, peer_name, conn_type, ip in rows:
        key = (uuid, cid)
        if action == "new" or key not in open_:
            s = {"device_id": dev, "start": at, "end": None, "ip": ip, "peer_id": None, "peer_name": None,
                 "operator": None, "type": None, "files": [], "_key": key}
            open_[key] = s
            out.append(s)
        s = open_[key]
        if peer_id:
            s["peer_id"], s["peer_name"] = peer_id, peer_name
            s["operator"] = operators.get(peer_id)
            s["type"] = CONN_TYPES.get(conn_type, f"type {conn_type}")
        if action == "close":
            s["end"] = at
            del open_[key]
    for s in out:
        # the signed-in operator whose connect code opened the session (D-029) wins over the PC registry
        s["operator"] = gate.operator_for(db, s["device_id"], s["peer_id"], s["start"], s["end"]) or s["operator"]
        # no peer = never logged in: either the customer did not accept, or the gate refused the login
        s["refused"] = not s["peer_id"] and gate.refused_in(db, s["device_id"], s["start"], s["end"])
        uuid, cid = s.pop("_key")
        end = s["end"] or "9999"
        rows = db.execute(
            "SELECT received_at, type, path, num, files FROM file_events WHERE device_uuid=? AND conn_id=? "
            "AND received_at >= ? AND received_at <= ? ORDER BY received_at", (uuid, cid, s["start"], end))
        s["files"] = [{"at": at, "type": t, "path": p, "num": n, "files": json.loads(f)} for at, t, p, n, f in rows]
    return out


class Handler(BaseHTTPRequestHandler):
    db: sqlite3.Connection
    gate_key = None  # Ed25519 private key for /api/sektora/verify (D-029); None = gate not configured
    lock = threading.Lock()
    routes = {"/api/audit/conn": store_conn, "/api/audit/file": store_file, "/api/audit/alarm": store_alarm}

    def _reply(self, status: int, body: bytes = b"") -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._reply(400)
        if length < 0 or length > MAX_BODY:
            # not read: closing with unread data resets the connection, acceptable for an oversized request
            self.close_connection = True
            return self._reply(413 if length > MAX_BODY else 400)
        # Always consume the body before answering: closing a socket with unread data makes Windows send a
        # reset, so the client would see "connection aborted" instead of our status (test run 2026-11-15).
        raw = self.rfile.read(length) if length else b""
        if self.path == "/api/sektora/verify":
            return self._verify(raw)
        store = self.routes.get(self.path)
        if store is None:
            # heartbeat/sysinfo and other RustDesk Pro calls: read and dropped, never stored
            return self._reply(404)
        if not raw:
            return self._reply(400)
        try:
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise Rejected("body is not an object")
            with self.lock:
                store(self.db, body, self.client_address[0])
        except (ValueError, Rejected) as exc:
            self.log_message("rejected %s: %s", self.path, exc)
            return self._reply(400)
        except sqlite3.Error as exc:
            # 5xx: the client retries, the nonce keeps it from being stored twice
            self.log_message("db error on %s: %s", self.path, exc)
            return self._reply(503)
        self._reply(200)

    def _verify(self, raw: bytes) -> None:
        """Operator gate verdict for a customer PC (D-029): 200 + base64(signature || JSON)."""
        if self.gate_key is None:
            return self._reply(503)
        try:
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise gate.GateError("body is not an object")
            with self.lock:
                answer = gate.verify(self.db, self.gate_key, body, self.client_address[0])
        except (ValueError, gate.GateError) as exc:
            self.log_message("rejected %s: %s", self.path, exc)
            return self._reply(400)
        except sqlite3.Error as exc:
            self.log_message("db error on %s: %s", self.path, exc)
            return self._reply(503)
        self._reply(200, answer)

    def do_GET(self) -> None:  # noqa: N802
        self._reply(404)

    def log_message(self, fmt: str, *args) -> None:  # one line per request, no bodies
        sys.stderr.write(f"{now_iso()} {self.client_address[0]} {fmt % args}\n")


def make_server(db: sqlite3.Connection, host: str, port: int, gate_key=None) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"db": db, "gate_key": gate_key})
    return ThreadingHTTPServer((host, port), handler)


def make_operator_server(db: sqlite3.Connection, port: int, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    """Operator page (D-029). Loopback only until the region server has TLS: reach it through an SSH tunnel."""
    handler = type("BoundOperatorHandler", (gate.OperatorHandler,), {"db": db, "lock": Handler.lock})
    return ThreadingHTTPServer((host, port), handler)


def _gate_key_path() -> str:
    return os.environ.get("GATE_KEY") or os.path.join(os.path.dirname(os.path.abspath(_env_db())), "gate.key")


def _env_retention() -> int:
    raw = os.environ.get("AUDIT_RETENTION_DAYS", "")
    if not raw.isdigit() or int(raw) < 1:
        raise SystemExit("AUDIT_RETENTION_DAYS must be set to a positive number of days")
    return int(raw)


def _env_db() -> str:
    path = os.environ.get("AUDIT_DB", "")
    if not path:
        raise SystemExit("AUDIT_DB must be set to the SQLite file path")
    return path


def serve(host: str, port: int, operator_port: int) -> None:
    retention = _env_retention()
    db = connect(_env_db())
    key = gate.load_or_create_key(_gate_key_path())
    server = make_server(db, host, port, key)
    operator_server = make_operator_server(db, operator_port)

    def purge_loop() -> None:
        while True:
            with Handler.lock:
                n = purge(db, retention) + gate.purge(db, retention)
            sys.stderr.write(f"{now_iso()} purge: {n} expired record(s) removed (retention {retention} days)\n")
            threading.Event().wait(PURGE_EVERY_SEC)

    threading.Thread(target=purge_loop, daemon=True).start()
    threading.Thread(target=operator_server.serve_forever, daemon=True).start()
    sys.stderr.write(f"{now_iso()} audit log + gate on {host}:{port}, operator page on 127.0.0.1:{operator_port}, "
                     f"gate public key {gate.public_key_b64(key)}\n")
    server.serve_forever()


def format_session(s: dict) -> str:
    if s.get("refused"):
        who = "none: refused by the SektoNova check (no valid connect code)"
    elif not s["peer_id"]:
        who = "none: not accepted by the customer"
    else:
        who = s["operator"] or f"UNREGISTERED PC {s['peer_id']} ({s['peer_name']})"
    kind = f"  {s['type']}" if s["type"] else ""
    line = f"{s['start']} -> {s['end'] or 'open'}  customer {s['device_id']}{kind}  operator {who}  from {s['ip']}"
    for f in s["files"]:
        # a single file comes with an empty name; its name is the last part of the path
        names = ", ".join(f"{n or f['path']} ({size} B)" for n, size in f["files"]) or f["path"]
        # rustdesk FileAuditType: 0 = customer PC sent, 1 = customer PC received
        direction = {0: "sent to operator", 1: "received from operator"}.get(f["type"], f"type {f['type']}")
        line += f"\n    files {direction} at {f['at']}: {f['num']} file(s) {names}"
    return line


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="SektoNova Connect session audit log")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=21114)
    s.add_argument("--operator-port", type=int, default=21120)
    acc = sub.add_parser("account", help="operator accounts for the operator page (D-029)")
    acc.add_argument("op", choices=["add", "disable", "list"])
    acc.add_argument("username", nargs="?")
    acc.add_argument("display_name", nargs="?")
    sub.add_parser("gate-pubkey", help="public key to put into client/regions.json gate_key")
    o = sub.add_parser("operator")
    o.add_argument("op", choices=["add", "remove", "list"])
    o.add_argument("peer_id", nargs="?")
    o.add_argument("name", nargs="?")
    r = sub.add_parser("report")
    r.add_argument("--since")
    r.add_argument("--device")
    sub.add_parser("purge")
    a = p.parse_args(argv)

    if a.cmd == "serve":
        serve(a.host, a.port, a.operator_port)
        return 0
    if a.cmd == "gate-pubkey":
        print(gate.public_key_b64(gate.load_or_create_key(_gate_key_path())))
        return 0
    db = connect(_env_db())
    try:
        return _run(p, a, db)
    finally:
        db.close()


def _run(p: argparse.ArgumentParser, a: argparse.Namespace, db: sqlite3.Connection) -> int:
    if a.cmd == "account":
        if a.op == "list":
            for user, name, disabled, at in db.execute(
                    "SELECT username, display_name, disabled, created_at FROM op_accounts ORDER BY username"):
                print(f"{user}\t{name}\t{'disabled' if disabled else 'active'}\t{at}")
        elif a.op == "add":
            if not a.username or not a.display_name:
                p.error("account add <username> <display name>")
            import getpass
            password = getpass.getpass("Password (min 12 characters): ")
            if password != getpass.getpass("Repeat password: "):
                p.error("passwords differ")
            try:
                secret = gate.add_account(db, a.username, a.display_name, password)
            except (gate.GateError, sqlite3.IntegrityError) as exc:
                p.error(str(exc))
            print("Add this to the authenticator app (Google Authenticator, Microsoft Authenticator, ...):")
            print(f"  secret: {secret}")
            print(f"  link:   {gate.otpauth_uri(a.username, secret)}")
        else:
            if not a.username:
                p.error("account disable <username>")
            db.execute("UPDATE op_accounts SET disabled = 1 WHERE username = ?", (a.username,))
            db.execute("DELETE FROM op_sessions WHERE username = ?", (a.username,))
            db.execute("DELETE FROM connect_codes WHERE username = ?", (a.username,))
            db.commit()
    elif a.cmd == "operator":
        if a.op == "list":
            for pid, name, at in db.execute("SELECT peer_id, name, added_at FROM operators ORDER BY name"):
                print(f"{pid}\t{name}\t{at}")
        elif a.op == "add":
            if not a.peer_id or not ID_RE.match(a.peer_id) or not a.name:
                p.error("operator add <peer_id 6-12 digits> <name>")
            db.execute("INSERT OR REPLACE INTO operators VALUES (?,?,?)", (a.peer_id, a.name, now_iso()))
            db.commit()
        else:
            if not a.peer_id:
                p.error("operator remove <peer_id>")
            db.execute("DELETE FROM operators WHERE peer_id = ?", (a.peer_id,))
            db.commit()
    elif a.cmd == "report":
        for sess in sessions(db, a.since, a.device):
            print(format_session(sess))
        for line in alarms(db, a.since, a.device):
            print(line)
    elif a.cmd == "purge":
        print(purge(db, _env_retention()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
