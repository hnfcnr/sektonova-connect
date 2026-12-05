"""Tests for the session audit log: real HTTP server on a free local port, real SQLite file.

Payloads mirror what RustDesk 1.5.1 posts (src/server/connection.rs post_conn_audit / post_file_audit).
"""

import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import audit  # noqa: E402

DEVICE = {"id": "100200300", "uuid": "dXVpZC1vZi1jdXN0b21lcg==", "conn_id": 7}


def conn_event(nonce, **extra):
    return {**DEVICE, "session_id": 0, "nonce": nonce, **extra}


def file_event(nonce, typ, files, name="Ali-PC", path="C:/x"):
    info = {"ip": "203.0.113.5", "name": name, "num": len(files), "files": files}
    return {**DEVICE, "nonce": nonce, "peer_id": "123456789", "type": typ, "path": path,
            "is_file": False, "info": json.dumps(info)}


class AuditServerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = audit.connect(os.path.join(self.tmp.name, "audit.db"))
        self.server = audit.make_server(self.db, "127.0.0.1", 0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.db.close()
        self.tmp.cleanup()

    def post(self, path, body, raw=None):
        data = raw if raw is not None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_success_is_200_with_empty_body(self):
        # The client retries any non-empty 2xx body (connection.rs post_audit_async).
        status, body = self.post("/api/audit/conn", conn_event("11111111-aaaa", ip="203.0.113.5", action="new"))
        self.assertEqual((status, body), (200, b""))

    def test_full_session_with_operator_and_files(self):
        self.db.execute("INSERT INTO operators VALUES ('123456789', 'Ali Destek', '2026-11-13')")
        self.db.commit()
        self.post("/api/audit/conn", conn_event("00000001-a", ip="203.0.113.5", action="new"))
        self.post("/api/audit/conn", conn_event("00000002-a", peer=["123456789", "Ali-PC"], type=0))
        self.post("/api/audit/file", file_event("00000003-a", 1, [["rapor.xlsx", 2048]]))
        self.post("/api/audit/conn", conn_event("00000004-a", action="close"))
        [s] = audit.sessions(self.db)
        self.assertEqual(s["device_id"], "100200300")
        self.assertEqual(s["operator"], "Ali Destek")
        self.assertEqual(s["ip"], "203.0.113.5")
        self.assertIsNotNone(s["end"])
        self.assertEqual(s["files"][0]["files"], [["rapor.xlsx", 2048]])
        text = audit.format_session(s)
        self.assertIn("Ali Destek", text)
        self.assertIn("received from operator", text)
        self.assertIn("remote control", text)

    def test_single_file_shows_its_name_and_no_folder_path(self):
        # Live test 2026-11-15: one file arrives with an empty name and the full path in "path".
        self.post("/api/audit/conn", conn_event("00000061-a", ip="203.0.113.5", action="new"))
        self.post("/api/audit/conn", conn_event("00000062-a", peer=["123456789", "Ali-PC"], type=1))
        self.post("/api/audit/file", file_event("00000063-a", 1, [["", 4096]], path="C:\\Users\\Ayse\\Desktop\\fatura.pdf"))
        self.post("/api/audit/file", file_event("00000064-a", 0, [["", 10]], path="/home/ayse/notlar.txt"))
        [s] = audit.sessions(self.db)
        text = audit.format_session(s)
        self.assertIn("fatura.pdf (4096 B)", text)
        self.assertIn("notlar.txt (10 B)", text)
        self.assertIn("file transfer", text)
        stored = json.dumps(self.db.execute("SELECT * FROM file_events").fetchall())
        self.assertNotIn("Ayse", stored)
        self.assertNotIn("ayse", stored)

    def test_old_records_with_full_paths_are_trimmed_on_start(self):
        self.post("/api/audit/file", file_event("00000071-a", 1, [["", 1]]))
        self.db.execute("UPDATE file_events SET path = 'C:\\Users\\Ayse\\a.txt'")
        self.db.commit()
        path = self.db.execute("PRAGMA database_list").fetchone()[2]
        again = audit.connect(path)
        try:
            self.assertEqual(again.execute("SELECT path FROM file_events").fetchall(), [("a.txt",)])
        finally:
            again.close()

    def test_unaccepted_request_is_labelled(self):
        self.post("/api/audit/conn", conn_event("00000081-a", ip="203.0.113.5", action="new"))
        self.post("/api/audit/conn", conn_event("00000082-a", action="close"))
        [s] = audit.sessions(self.db)
        self.assertIn("not accepted by the customer", audit.format_session(s))

    def test_unregistered_operator_pc_is_flagged(self):
        self.post("/api/audit/conn", conn_event("00000011-a", ip="203.0.113.5", action="new"))
        self.post("/api/audit/conn", conn_event("00000012-a", peer=["555555555", "unknown"], type=0))
        [s] = audit.sessions(self.db)
        self.assertIsNone(s["operator"])
        self.assertIn("UNREGISTERED PC 555555555", audit.format_session(s))

    def test_retried_record_is_stored_once(self):
        ev = conn_event("00000021-a", ip="203.0.113.5", action="new")
        self.assertEqual(self.post("/api/audit/conn", ev)[0], 200)
        self.assertEqual(self.post("/api/audit/conn", ev)[0], 200)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM conn_events").fetchone()[0], 1)

    def test_invalid_records_are_rejected_with_400(self):
        for body in ({"id": "100200300"}, conn_event("bad nonce!"), {**conn_event("00000031-a"), "id": "x"},
                     conn_event("00000032-a", peer="notalist"), [1, 2]):
            self.assertEqual(self.post("/api/audit/conn", body)[0], 400, body)
        self.assertEqual(self.post("/api/audit/conn", None, raw=b"{not json")[0], 400)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM conn_events").fetchone()[0], 0)

    def test_oversized_body_is_refused(self):
        big = conn_event("00000041-a", action="x" * (audit.MAX_BODY + 1))
        try:
            status = self.post("/api/audit/conn", big)[0]
        except (ConnectionError, urllib.error.URLError):
            status = 413  # the server may close the socket before the client finished sending
        self.assertEqual(status, 413)

    def test_heartbeat_and_sysinfo_are_not_stored(self):
        for path in ("/api/heartbeat", "/api/sysinfo", "/api/sysinfo_ver"):
            self.assertEqual(self.post(path, {"id": "100200300", "hostname": "KASA-1"})[0], 404)
        tables = [r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for t in tables:
            dump = json.dumps(self.db.execute(f"SELECT * FROM {t}").fetchall())
            self.assertNotIn("KASA-1", dump)

    def test_login_alarms_are_stored_once_and_reported(self):
        # body as rustdesk connection.rs post_alarm_audit sends it; typ 100 = staff lockout (D-031)
        info = json.dumps({"ip": "198.51.100.7", "id": "500600700", "name": "unknown", "extra": "dropped"})
        alarm = {**DEVICE, "nonce": "000000a1-a", "typ": 100, "info": info}
        self.assertEqual(self.post("/api/audit/alarm", alarm), (200, b""))
        self.assertEqual(self.post("/api/audit/alarm", alarm), (200, b""))  # retried
        [line] = audit.alarms(self.db)
        self.assertIn("staff computer locked for 30 minutes", line)
        self.assertIn("from 198.51.100.7", line)
        self.assertNotIn("dropped", json.dumps(self.db.execute("SELECT * FROM alarm_events").fetchall()))
        self.assertEqual(self.post("/api/audit/alarm", {**alarm, "nonce": "000000a2-a", "info": "{"})[0], 400)
        self.db.execute("UPDATE alarm_events SET received_at = '2000-01-01T00:00:00+00:00'")
        self.assertEqual(audit.purge(self.db, 30), 1)

    def test_purge_removes_only_old_records(self):
        self.post("/api/audit/conn", conn_event("00000051-a", ip="203.0.113.5", action="new"))
        self.db.execute("UPDATE conn_events SET received_at = '2000-01-01T00:00:00+00:00'")
        self.post("/api/audit/conn", conn_event("00000052-a", action="close"))
        self.assertEqual(audit.purge(self.db, 30), 1)
        self.assertEqual(self.db.execute("SELECT nonce FROM conn_events").fetchall(), [("00000052-a",)])


class ConfigTest(unittest.TestCase):
    def test_serve_refuses_to_start_without_retention(self):
        old = os.environ.pop("AUDIT_RETENTION_DAYS", None)
        try:
            with self.assertRaises(SystemExit):
                audit._env_retention()
            os.environ["AUDIT_RETENTION_DAYS"] = "0"
            with self.assertRaises(SystemExit):
                audit._env_retention()
        finally:
            os.environ.pop("AUDIT_RETENTION_DAYS", None)
            if old is not None:
                os.environ["AUDIT_RETENTION_DAYS"] = old

    def test_operator_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.environ["AUDIT_DB"] = os.path.join(tmp, "a.db")
            try:
                self.assertEqual(audit.main(["operator", "add", "123456789", "Ali Destek"]), 0)
                db = sqlite3.connect(os.environ["AUDIT_DB"])
                self.assertEqual(db.execute("SELECT name FROM operators").fetchall(), [("Ali Destek",)])
                db.close()
                with self.assertRaises(SystemExit):
                    audit.main(["operator", "add", "12", "x"])
            finally:
                os.environ.pop("AUDIT_DB")


if __name__ == "__main__":
    unittest.main()
