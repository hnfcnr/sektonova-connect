"""Tests for the operator gate (D-029): accounts + TOTP, connect codes, signed verdicts, operator page."""

import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import audit  # noqa: E402
import gate  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

PASSWORD = "dogru-at-pil-zimba"  # pm-allow: test-only operator password for a throwaway test database
CUSTOMER = "100200300"
SALT, CHALLENGE = "kSaltOfTheCustomerPc", "a1b2c3"


def open_verdict(key, blob: bytes) -> dict:
    raw = base64.b64decode(blob)
    sig, msg = raw[:64], raw[64:]
    key.public_key().verify(sig, msg)  # raises if forged
    return json.loads(msg)


class GateLogicTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = audit.connect(os.path.join(self.tmp.name, "a.db"))
        self.key = Ed25519PrivateKey.generate()
        self.secret = gate.add_account(self.db, "ali", "Ali Destek", PASSWORD)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def totp(self, now):
        return gate.totp_at(self.secret, int(now // gate.TOTP_STEP))

    def test_totp_matches_rfc6238_vector(self):
        # RFC 6238 appendix B, SHA1, T=59 -> 94287082 (8 digits); we use the last 6
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(gate.totp_at(secret, 59 // 30), "287082")

    def test_login_needs_password_and_fresh_totp(self):
        now = time.time()
        self.assertIsNone(gate.login(self.db, "ali", PASSWORD, "000000" if self.totp(now) != "000000" else "111111", now))
        self.assertIsNone(gate.login(self.db, "ali", "wrong-password!", self.totp(now), now))
        token = gate.login(self.db, "ali", PASSWORD, self.totp(now), now)
        self.assertIsNotNone(token)
        self.assertEqual(gate.session_user(self.db, token, now), "ali")
        # the same TOTP code cannot be used twice
        self.assertIsNone(gate.login(self.db, "ali", PASSWORD, self.totp(now), now))
        self.assertIsNone(gate.session_user(self.db, token, now + gate.SESSION_TTL_SEC + 1))

    def test_account_locks_after_repeated_failures(self):
        now = time.time()
        for _ in range(gate.MAX_LOGIN_FAILURES):
            gate.login(self.db, "ali", "wrong-password!", "123456", now)
        self.assertIsNone(gate.login(self.db, "ali", PASSWORD, self.totp(now + 60), now + 60))
        self.assertIsNotNone(gate.login(self.db, "ali", PASSWORD, self.totp(now + gate.LOCK_SEC + 60),
                                        now + gate.LOCK_SEC + 60))

    def test_weak_or_malformed_accounts_are_refused(self):
        for user, name, pw in (("al", "A", PASSWORD), ("Ali!", "A", PASSWORD), ("veli", " ", PASSWORD),
                               ("veli", "Veli", "short")):
            with self.assertRaises(gate.GateError):
                gate.add_account(self.db, user, name, pw)

    def verify(self, sent: bytes, device=CUSTOMER, now=None):
        body = {"id": device, "salt": SALT, "challenge": CHALLENGE, "nonce": "n-1",
                "peer_id": "500600700", "hash": base64.b64encode(sent).decode()}
        return open_verdict(self.key, gate.verify(self.db, self.key, body, "203.0.113.5", now))

    def test_valid_code_gives_signed_ok_with_operator(self):
        code = gate.create_code(self.db, "ali", CUSTOMER)
        v = self.verify(gate.client_hash(code, SALT, CHALLENGE))
        self.assertEqual(v, {"v": 1, "id": CUSTOMER, "challenge": CHALLENGE, "nonce": "n-1", "ok": True,
                             "operator": "Ali Destek"})

    def test_code_is_reusable_within_its_lifetime_for_more_connections(self):
        # the remote control window and a file transfer window are separate connections
        code = gate.create_code(self.db, "ali", CUSTOMER)
        for _ in range(2):
            self.assertTrue(self.verify(gate.client_hash(code, SALT, CHALLENGE))["ok"])

    def test_no_code_wrong_code_other_customer_or_expired_code_is_refused(self):
        code = gate.create_code(self.db, "ali", CUSTOMER)
        self.assertFalse(self.verify(b"")["ok"])
        self.assertFalse(self.verify(gate.client_hash("not-the-code", SALT, CHALLENGE))["ok"])
        self.assertFalse(self.verify(gate.client_hash(code, SALT, CHALLENGE), device="999888777")["ok"])
        later = time.time() + gate.CODE_TTL_SEC + 1
        self.assertFalse(self.verify(gate.client_hash(code, SALT, CHALLENGE), now=later)["ok"])

    def test_disabled_operator_codes_stop_working(self):
        code = gate.create_code(self.db, "ali", CUSTOMER)
        os.environ["AUDIT_DB"] = os.path.join(self.tmp.name, "a.db")
        try:
            self.assertEqual(audit.main(["account", "disable", "ali"]), 0)
        finally:
            os.environ.pop("AUDIT_DB")
        self.assertFalse(self.verify(gate.client_hash(code, SALT, CHALLENGE))["ok"])

    def test_malformed_verify_input_is_an_error(self):
        for body in ({"id": "x"}, {"id": CUSTOMER, "salt": "", "challenge": "c", "nonce": "n"},
                     {"id": CUSTOMER, "salt": "s", "challenge": "c", "nonce": "n", "hash": "%%%"}):
            with self.assertRaises(gate.GateError):
                gate.verify(self.db, self.key, body, "203.0.113.5")

    def test_report_names_the_signed_in_operator(self):
        code = gate.create_code(self.db, "ali", CUSTOMER)
        self.verify(gate.client_hash(code, SALT, CHALLENGE))
        dev = {"id": CUSTOMER, "uuid": "dXVpZA==", "conn_id": 3, "session_id": 0}
        audit.store_conn(self.db, {**dev, "nonce": "0000000a-1", "ip": "203.0.113.5", "action": "new"}, "x")
        audit.store_conn(self.db, {**dev, "nonce": "0000000a-2", "peer": ["500600700", "PC"], "type": 0}, "x")
        [s] = audit.sessions(self.db)
        self.assertEqual(s["operator"], "Ali Destek")

    def test_report_tells_gate_refusals_apart_from_customer_refusals(self):
        clock = iter(f"2026-11-16T11:{m:02d}:{sec:02d}+00:00" for m, sec in
                     ((24, 46), (24, 47), (25, 3), (25, 10), (25, 11), (25, 40), (25, 50)))
        tick = lambda: next(clock)  # noqa: E731
        dev = {"id": CUSTOMER, "uuid": "dXVpZA==", "session_id": 0}
        with mock.patch.object(audit, "now_iso", tick), mock.patch.object(gate, "now_iso", tick):
            # 1: the gate refused the login (no code), the session closed without a peer
            audit.store_conn(self.db, {**dev, "conn_id": 1, "nonce": "0000000b-1", "ip": "203.0.113.5",
                                       "action": "new"}, "x")
            self.assertFalse(self.verify(b"")["ok"])
            audit.store_conn(self.db, {**dev, "conn_id": 1, "nonce": "0000000b-2", "action": "close"}, "x")
            # 2: seconds later a valid code, but the customer did not accept; session 1's refusal lies within
            # the slack before session 2 starts and must not decide its label
            code = gate.create_code(self.db, "ali", CUSTOMER)
            audit.store_conn(self.db, {**dev, "conn_id": 2, "nonce": "0000000b-3", "ip": "203.0.113.5",
                                       "action": "new"}, "x")
            self.assertTrue(self.verify(gate.client_hash(code, SALT, CHALLENGE))["ok"])
            audit.store_conn(self.db, {**dev, "conn_id": 2, "nonce": "0000000b-4", "action": "close"}, "x")
        refused, unaccepted = audit.sessions(self.db)
        self.assertIn("refused by the SektoNova check", audit.format_session(refused))
        self.assertIn("not accepted by the customer", audit.format_session(unaccepted))

    def test_key_file_is_created_once_and_private(self):
        path = os.path.join(self.tmp.name, "gate.key")
        k1 = gate.load_or_create_key(path)
        k2 = gate.load_or_create_key(path)
        self.assertEqual(gate.public_key_b64(k1), gate.public_key_b64(k2))
        if os.name == "posix":
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


class GateHttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = audit.connect(os.path.join(self.tmp.name, "a.db"))
        self.key = Ed25519PrivateKey.generate()
        self.secret = gate.add_account(self.db, "ali", "Ali Destek", PASSWORD)
        self.servers = [audit.make_server(self.db, "127.0.0.1", 0, self.key), audit.make_operator_server(self.db, 0)]
        for s in self.servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.api = f"http://127.0.0.1:{self.servers[0].server_address[1]}"
        self.page = f"http://127.0.0.1:{self.servers[1].server_address[1]}"

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.db.close()
        self.tmp.cleanup()

    def request(self, url, data=None, headers=None, method=None):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        opener = urllib.request.build_opener(NoRedirect)
        try:
            with opener.open(req, timeout=5) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers

    def form(self, path, fields, cookie=None, origin=None):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            headers["Cookie"] = cookie
        if origin:
            headers["Origin"] = origin
        return self.request(self.page + path, urllib.parse.urlencode(fields).encode(), headers, "POST")

    def login_cookie(self):
        totp = gate.totp_at(self.secret, int(time.time() // gate.TOTP_STEP))
        status, _, headers = self.form("/login", {"username": "ali", "password": PASSWORD, "totp": totp})
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return cookie.split(";")[0]

    def test_operator_gets_a_link_with_a_code_that_the_gate_accepts(self):
        status, body, _ = self.request(self.page + "/")
        self.assertIn("Doğrulama kodu".encode(), body)
        cookie = self.login_cookie()
        status, body, _ = self.form("/connect", {"id": CUSTOMER}, cookie)
        self.assertEqual(status, 200)
        text = body.decode()
        code = text.split("password=")[1].split('"')[0]  # pm-allow: reads the one-time code from the test page
        self.assertIn(f"sektonovaconnect://connect/{CUSTOMER}?password=", text)
        sent = base64.b64encode(gate.client_hash(code, SALT, CHALLENGE)).decode()
        status, blob, _ = self.request(self.api + "/api/sektora/verify", json.dumps(
            {"id": CUSTOMER, "salt": SALT, "challenge": CHALLENGE, "nonce": "n-2", "hash": sent}).encode(),
            {"Content-Type": "application/json"}, "POST")
        self.assertEqual(status, 200)
        self.assertTrue(open_verdict(self.key, blob)["ok"])

    def test_connect_without_login_or_from_another_origin_is_refused(self):
        status, _, headers = self.form("/connect", {"id": CUSTOMER})
        self.assertEqual((status, headers["Location"]), (303, "/"))
        cookie = self.login_cookie()
        status, _, _ = self.form("/connect", {"id": CUSTOMER}, cookie, origin="http://evil.example")
        self.assertEqual(status, 403)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM connect_codes").fetchone()[0], 0)

    def test_browser_login_from_the_page_itself_is_accepted(self):
        # Browsers send the page's own Origin with its form posts only if the referrer policy allows it;
        # "no-referrer" makes them send "Origin: null", which the CSRF check must keep refusing.
        _, _, headers = self.request(self.page + "/")
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        totp = gate.totp_at(self.secret, int(time.time() // gate.TOTP_STEP))
        fields = {"username": "ali", "password": PASSWORD, "totp": totp}
        status, _, _ = self.form("/login", fields, origin="null")
        self.assertEqual(status, 403)
        status, _, headers = self.form("/login", fields, origin=self.page)
        self.assertEqual(status, 303)
        self.assertIn("sc_operator=", headers["Set-Cookie"])

    def test_failed_login_sets_no_cookie(self):
        status, body, headers = self.form("/login", {"username": "ali", "password": PASSWORD, "totp": "000000"})
        self.assertEqual(status, 200)
        self.assertIsNone(headers.get("Set-Cookie"))
        self.assertIn("Giriş başarısız".encode(), body)

    def test_verify_without_gate_key_is_unavailable(self):
        server = audit.make_server(self.db, "127.0.0.1", 0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status, _, _ = self.request(f"http://127.0.0.1:{server.server_address[1]}/api/sektora/verify",
                                        b'{"id":"100200300"}', {"Content-Type": "application/json"}, "POST")
            self.assertEqual(status, 503)
        finally:
            server.shutdown()
            server.server_close()

    def test_operator_page_listens_on_loopback_only(self):
        self.assertEqual(self.servers[1].server_address[0], "127.0.0.1")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


if __name__ == "__main__":
    unittest.main()
