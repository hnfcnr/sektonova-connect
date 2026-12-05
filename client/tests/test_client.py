"""Checks for the SektoraConnect client customization (stdlib unittest).

Fast tests always run. The patch-apply test clones pinned upstream into .cache/ and runs
only when SEKTORA_UPSTREAM_TEST=1 (used by the project verify command).
"""

import json
import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "client"))

import prepare  # noqa: E402

SETTINGS = json.loads((ROOT / "client" / "sektora-settings.json").read_text(encoding="utf-8"))
OVERRIDE = SETTINGS["override-settings"]


class SettingsTest(unittest.TestCase):
    def test_every_session_needs_a_click_on_the_customer_side(self):
        self.assertEqual(OVERRIDE["approve-mode"], "click")
        self.assertEqual(OVERRIDE["allow-logon-screen-password"], "N")
        self.assertEqual(OVERRIDE["allow-deep-link-password"], "N")

    def test_connection_window_cannot_be_hidden(self):
        self.assertEqual(OVERRIDE["allow-hide-cm"], "N")

    def test_installable_but_no_unattended_access(self):
        # D-019: installed as a service on the cash desk PC; every session still needs Accept.
        self.assertEqual(SETTINGS["disable-installation"], "N")
        self.assertEqual(OVERRIDE["approve-mode"], "click")
        self.assertEqual(OVERRIDE["disable-change-permanent-password"], "Y")
        self.assertEqual(OVERRIDE["enable-remote-restart"], "N")

    def test_client_cannot_be_pointed_elsewhere(self):
        self.assertEqual(OVERRIDE["hide-server-settings"], "Y")
        self.assertEqual(OVERRIDE["allow-deep-link-server-settings"], "N")
        self.assertEqual(OVERRIDE["allow-command-line-settings-when-settings-disabled"], "N")

    def test_rendezvous_keeps_udp_because_oss_server_has_no_tcp_key_exchange(self):
        # disable-udp=Y makes the client wait for a KeyExchange on TCP 21116 (src/common.rs
        # key_exchange) that rustdesk-server OSS 1.1.16 never sends: hand test 2026-11-10, every
        # client stayed "connecting".
        self.assertNotIn("disable-udp", OVERRIDE)

    def test_printer_settings_hidden_because_no_driver_is_shipped(self):
        self.assertEqual(OVERRIDE["hide-remote-printer-settings"], "Y")

    def test_no_update_from_upstream_rustdesk(self):
        self.assertEqual(OVERRIDE["enable-check-update"], "N")
        self.assertEqual(OVERRIDE["allow-auto-update"], "N")

    def test_rustdesk_attribution_stays_visible(self):
        # AGPL-3.0 fork: keep "Powered by RustDesk".
        self.assertEqual(OVERRIDE["hide-powered-by-me"], "N")

    def test_server_and_key_match_hbb_common_patch(self):
        patch = (ROOT / "client" / "patches" / "hbb_common.patch").read_text(encoding="utf-8")
        server = re.search(r'^\+pub const RENDEZVOUS_SERVERS: &\[&str\] = &\["([^"]+)"\];', patch, re.M)
        key = re.search(r'^\+pub const RS_PUB_KEY: &str = "([^"]+)";', patch, re.M)
        self.assertIsNotNone(server)
        self.assertIsNotNone(key)
        self.assertEqual(server.group(1), OVERRIDE["custom-rendezvous-server"])
        self.assertEqual(key.group(1), OVERRIDE["key"])


class KvkkTextTest(unittest.TestCase):
    DOC = "# T\n\n## 1. Veri\n\nSektora **A.Ş.**\n\n## 7. Haklar\n\nmetin $x 'q'\n\n## 8. Onay\n\nkutu\n"

    def test_extracts_sections_one_to_seven_only(self):
        text = prepare.kvkk_text(self.DOC, allow_draft=False)
        self.assertTrue(text.startswith("1. Veri"))
        self.assertIn("Sektora A.Ş.", text)
        self.assertNotIn("Onay", text)

    def test_draft_placeholders_block_customer_builds(self):
        doc = self.DOC.replace("metin", prepare.PLACEHOLDER)
        with self.assertRaises(prepare.PrepareError):
            prepare.kvkk_text(doc, allow_draft=False)
        self.assertIn(prepare.PLACEHOLDER, prepare.kvkk_text(doc, allow_draft=True))

    def test_dart_string_escapes_quotes_and_dollar(self):
        out = prepare.dart_string("a'b $c")
        self.assertEqual(out, "    'a\\'b \\$c\\n'")


@unittest.skipUnless(os.environ.get("SEKTORA_UPSTREAM_TEST") == "1", "set SEKTORA_UPSTREAM_TEST=1")
class UpstreamPatchTest(unittest.TestCase):
    def test_patches_apply_to_pinned_upstream(self):
        work = ROOT / ".cache" / "rustdesk"
        prepare.prepare(work, allow_draft=True)
        settings = work / "src" / "sektora_settings.json"
        self.assertEqual(json.loads(settings.read_text(encoding="utf-8")), SETTINGS)
        common = (work / "src" / "common.rs").read_text(encoding="utf-8")
        self.assertIn('include_str!("sektora_settings.json")', common)
        page = (work / "flutter" / "lib" / "desktop" / "pages" / "server_page.dart").read_text(encoding="utf-8")
        self.assertIn("SektoraKvkkConsent(builder: (consented)", page)
        self.assertEqual(page.count("if (!consented) return;"), 2)
        # Install renames rustdesk.exe to SektoraConnect.exe (hand test 2026-11-10: exit code 9059 without it).
        windows = (work / "src" / "platform" / "windows.rs").read_text(encoding="utf-8")
        self.assertEqual(windows.count("{copy_exe}\n{rename_exe}\n"), 2)
        # Upstream f4c0b13df7: no named-pipe installer handoff (0x800700E8 at the venue PC, 2026-11-10).
        self.assertFalse((work / "src" / "platform" / "windows" / "installer_handoff" / "gate.rs").exists())
        # mfx-dispatch uses a local patch, no download from a github.com commit URL (HTTP 429 in CI 2026-11-10).
        port = work / "res" / "vcpkg" / "mfx-dispatch"
        self.assertNotIn("vcpkg_download_distfile", (port / "portfile.cmake").read_text(encoding="utf-8"))
        self.assertTrue((port / "fix-missing-cstdint-import.patch").is_file())
        self.assertTrue((work / "flutter" / "lib" / "desktop" / "widgets" / "sektora_kvkk_text.dart").is_file())

    def test_sektora_icons_and_logos_replace_rustdesk_ones(self):
        work = ROOT / ".cache" / "rustdesk"
        prepare.prepare(work, allow_draft=True)
        for name, targets in prepare.BRAND_FILES.items():
            expected = (ROOT / "client" / "brand" / name).read_bytes()
            for target in targets:
                self.assertEqual((work / target).read_bytes(), expected, target)


if __name__ == "__main__":
    unittest.main()
