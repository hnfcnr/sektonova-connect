"""Checks for the SektoNovaConnect client customization (stdlib unittest).

Fast tests always run. The patch-apply test clones pinned upstream into .cache/ and runs
only when SEKTORA_UPSTREAM_TEST=1 (used by the project verify command).
"""

import json
import xml.etree.ElementTree as ET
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

    def test_audit_reports_go_to_our_server_port_21114(self):
        # D-027: without an explicit api-server the client derives http://<rendezvous host>:21114
        # (rustdesk src/common.rs get_api_server_) and posts session/file audit records there, where
        # server/audit listens. register-device=N would turn the API (and the audit log) off.
        self.assertNotIn("api-server", OVERRIDE)
        self.assertNotEqual(SETTINGS.get("register-device"), "N")
        compose = (ROOT / "server" / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('"serve", "--port", "21114"', compose)

    def test_printer_settings_hidden_because_no_driver_is_shipped(self):
        self.assertEqual(OVERRIDE["hide-remote-printer-settings"], "Y")

    def test_no_update_from_upstream_rustdesk(self):
        self.assertEqual(OVERRIDE["enable-check-update"], "N")
        self.assertEqual(OVERRIDE["allow-auto-update"], "N")

    def test_rustdesk_attribution_stays_visible(self):
        # AGPL-3.0 fork: keep "Powered by RustDesk".
        self.assertEqual(OVERRIDE["hide-powered-by-me"], "N")

    def test_server_and_key_come_from_the_region(self):
        # D-025: hbb_common.patch and the settings carry tokens; prepare.py --region fills both from the same entry.
        patch = (ROOT / "client" / "patches" / "hbb_common.patch").read_text(encoding="utf-8")
        server = re.search(r'^\+pub const RENDEZVOUS_SERVERS: &\[&str\] = &\["([^"]+)"\];', patch, re.M)
        key = re.search(r'^\+pub const RS_PUB_KEY: &str = "([^"]+)";', patch, re.M)
        self.assertEqual(server.group(1), prepare.SERVER_TOKEN)
        self.assertEqual(key.group(1), prepare.KEY_TOKEN)
        self.assertEqual(OVERRIDE["custom-rendezvous-server"], prepare.SERVER_TOKEN)
        self.assertEqual(OVERRIDE["key"], prepare.KEY_TOKEN)


class WorkflowTest(unittest.TestCase):
    def test_installer_artifact_carries_build_info_for_the_kasa_pin(self):
        # Senkronom's kasa installer compares this BuildDate with the installed one (registry) to upgrade.
        wf = (ROOT / ".github" / "workflows" / "build-windows.yml").read_text(encoding="utf-8")
        self.assertIn("pub const BUILD_DATE: &str", wf)
        self.assertIn("../installer/build-info.json", wf)
        self.assertIn('"buildDate"', wf)

    def test_windows_job_runs_on_the_self_hosted_runner(self):
        # D-033: hosted Windows minutes ran out; no path may assume the hosted image layout.
        wf = (ROOT / ".github" / "workflows" / "build-windows.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: [self-hosted, Windows, X64]", wf)
        self.assertIn("PSExecutionPolicyPreference: Bypass", wf)  # machine policy blocks step .ps1 files
        self.assertNotIn("windows-2022", wf.split("windows-x64:")[1].split("steps:")[0])
        self.assertNotIn("hostedtoolcache", wf)
        self.assertNotIn("x-gha", wf)
        self.assertIn("Flutter patch already applied", wf)  # SDK persists between runs
        self.assertIn("'[16.0,18.0)'", wf)  # Flutter 3.24 must pick VS 2022, not Build Tools 2026
        # rd\target is a junction to a persistent folder; it must be unlinked before checkout cleans
        self.assertIn("New-Item -ItemType Junction -Path rd\\target", wf)
        self.assertEqual(wf.count('cmd /c rmdir "$link"'), 2)


class GateTest(unittest.TestCase):
    def test_gate_source_has_one_key_token_and_fails_closed(self):
        src = (ROOT / "client" / "rust" / "sektora_gate.rs").read_text(encoding="utf-8")
        self.assertEqual(src.count(prepare.GATE_KEY_TOKEN), 1)
        # empty password -> refused without asking the server; any error -> caller refuses
        self.assertIn("return Ok(Verdict::Refused);", src)
        self.assertIn("gate verdict does not belong to this login", src)

    def test_ci_runs_the_gate_tests(self):
        wf = (ROOT / ".github" / "workflows" / "build-windows.yml").read_text(encoding="utf-8")
        self.assertIn('--features "$FEATURES" sektora_\n', wf)


class RegionTest(unittest.TestCase):
    def test_eu_region_resolves_server_and_key(self):
        eu = prepare.load_region("eu")
        ov = prepare.resolve_settings(SETTINGS, eu)["override-settings"]
        self.assertEqual(ov["custom-rendezvous-server"], eu["server"])
        self.assertEqual(ov["key"], eu["key"])
        self.assertEqual(OVERRIDE["custom-rendezvous-server"], prepare.SERVER_TOKEN)  # input untouched

    def test_region_without_server_refuses_to_build(self):
        # tr: Turkish server not rented yet (launch checklist B1/B2)
        with self.assertRaisesRegex(prepare.PrepareError, "no server/key/gate_key yet"):
            prepare.load_region("tr")

    def test_unknown_region_is_an_error(self):
        for name in ("de", "comment", ""):
            with self.assertRaisesRegex(prepare.PrepareError, "unknown region"):
                prepare.load_region(name)

    def test_every_region_has_a_consent_document_and_labels(self):
        regions = json.loads((ROOT / "client" / "regions.json").read_text(encoding="utf-8"))
        for name, r in regions.items():
            if name == "comment":
                continue
            doc = (ROOT / r["consent_doc"]).read_text(encoding="utf-8")
            text = prepare.kvkk_text(doc, allow_draft=True, placeholder=r["placeholder"])
            self.assertTrue(text.startswith("1."), name)
            self.assertEqual(set(r["labels"]), set(prepare.LABEL_KEYS), name)

    def test_notice_is_acknowledged_not_consented(self):
        # D-039 (KVK Kurulu 2026/347): the notice is only acknowledged ("okudum ve anladım"); the processing does
        # not rest on consent, and "Accept" is the technical connection permission.
        regions = json.loads((ROOT / "client" / "regions.json").read_text(encoding="utf-8"))
        self.assertEqual(regions["tr"]["labels"]["checkbox"], "Aydınlatma metnini okudum ve anladım.")
        self.assertEqual(regions["eu"]["labels"]["checkbox"], "I have read and understood the privacy notice.")
        for name in ("tr", "eu"):
            r = regions[name]
            shown = " ".join(r["labels"].values()) + prepare.kvkk_text(
                (ROOT / r["consent_doc"]).read_text(encoding="utf-8"), allow_draft=True, placeholder=r["placeholder"])
            for word in ("rıza", "Rıza", "I consent", "your consent", "Art. 6(1)(a)"):
                self.assertNotIn(word, shown, f"{name}: {word}")

    def test_eu_consent_draft_blocks_customer_builds(self):
        eu = prepare.load_region("eu")
        doc = (ROOT / eu["consent_doc"]).read_text(encoding="utf-8")
        with self.assertRaises(prepare.PrepareError):
            prepare.kvkk_text(doc, allow_draft=False, placeholder=eu["placeholder"])

    def test_consent_widget_uses_generated_labels_only(self):
        widget = (ROOT / "client" / "flutter" / "sektora_kvkk_consent.dart").read_text(encoding="utf-8")
        for k in prepare.LABEL_KEYS:
            self.assertIn(f"kSektoraConsent{k.capitalize()}", widget)
        self.assertNotIn("Okudum", widget)
        self.assertNotIn("Aydınlatma metnini oku", widget)


class StaffBuildTest(unittest.TestCase):
    """D-031: SektoNovaConnectPersonel for SektoNova staff's own computers, never for customers."""

    def setUp(self):
        self.customer = prepare.build_settings("customer")
        self.staff = prepare.build_settings("staff")

    def test_customer_build_is_the_unchanged_settings_file(self):
        self.assertEqual(self.customer, SETTINGS)

    def test_staff_build_has_its_own_name_so_it_never_replaces_the_customer_install(self):
        # the app name is the install folder, service, uninstall key and exe name; kasa looks for SektoNovaConnect
        self.assertEqual(self.staff["app-name"], "SektoNovaConnectPersonel")
        self.assertNotIn("comment", self.staff)

    def test_staff_build_is_unattended_with_a_permanent_password_only(self):
        ov = self.staff["override-settings"]
        self.assertEqual(ov["approve-mode"], "password")
        self.assertEqual(ov["verification-method"], "use-permanent-password")
        self.assertEqual(ov["hide-security-settings"], "N")  # staff set the password and 2FA there
        self.assertEqual(ov["disable-change-permanent-password"], "N")
        self.assertEqual(ov["enable-trusted-devices"], "N")  # 2FA code on every connection

    def test_staff_build_keeps_every_other_lockdown(self):
        changed = {"approve-mode", "verification-method", "hide-security-settings", "disable-change-permanent-password"}
        for k, v in OVERRIDE.items():
            if k not in changed:
                self.assertEqual(self.staff["override-settings"][k], v, k)
        self.assertEqual(self.staff["override-settings"]["hide-server-settings"], "Y")

    def test_staff_needs_a_longer_password_than_upstream(self):
        self.assertEqual(prepare.BUILDS["staff"]["min_password"], 16)
        self.assertTrue(prepare.BUILDS["staff"]["staff"])
        self.assertFalse(prepare.BUILDS["customer"]["staff"])

    def test_unknown_build_is_an_error(self):
        with self.assertRaisesRegex(prepare.PrepareError, "unknown build"):
            prepare.build_settings("admin")

    def test_staff_source_has_one_flag_token_and_requires_password_and_2fa(self):
        src = (ROOT / "client" / "rust" / "sektora_staff.rs").read_text(encoding="utf-8")
        self.assertEqual(src.count(prepare.STAFF_TOKEN), 1)
        self.assertIn("Config::has_permanent_password()", src)
        self.assertIn("crate::auth_2fa::get_2fa(None).is_none()", src)

    def test_every_build_has_its_own_icons(self):
        for build, spec in prepare.BUILDS.items():
            for name in prepare.BRAND_FILES:
                self.assertTrue((ROOT / "client" / "brand" / spec["brand"] / name).is_file(), f"{build}/{name}")
        icon = "icon.ico"
        self.assertNotEqual((ROOT / "client" / "brand" / "customer" / icon).read_bytes(),
                            (ROOT / "client" / "brand" / "staff" / icon).read_bytes())

    def test_workflow_builds_both_and_names_staff_artifacts_apart(self):
        wf = (ROOT / ".github" / "workflows" / "build-windows.yml").read_text(encoding="utf-8")
        self.assertIn("options: [customer, staff]", wf)
        self.assertIn("--build ${{ inputs.build }}", wf)
        self.assertIn("SektoNovaConnectPersonel", wf)


class AndroidBuildTest(unittest.TestCase):
    """D-031 phase 3: the SektoNovaConnect phone/tablet app only controls computers."""

    def test_android_app_cannot_be_controlled(self):
        android = prepare.build_settings("android")
        self.assertEqual(android["conn-type"], "outgoing")  # hbb_common is_outgoing_only (HARD_SETTINGS)
        self.assertNotIn("comment", android)
        self.assertEqual(android["app-name"], "SektoNovaConnect")  # sektonovaconnect:// links from the operator page
        self.assertEqual(android["override-settings"], OVERRIDE)  # same server lock-down as the customer build

    def test_every_android_launcher_icon_density_is_generated(self):
        icons = ROOT / "client" / "brand" / "android"
        for density in ("mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"):
            for name in ("ic_launcher", "ic_launcher_round", "ic_launcher_foreground", "ic_stat_logo"):
                self.assertTrue((icons / f"mipmap-{density}" / f"{name}.png").is_file(), f"{density}/{name}")

    def test_android_workflow_builds_arm64_with_the_android_settings(self):
        wf = (ROOT / ".github" / "workflows" / "build-android.yml").read_text(encoding="utf-8")
        self.assertIn("--build android", wf)
        self.assertIn("aarch64-linux-android", wf)
        self.assertIn("SektoNovaConnect-${{ inputs.region }}-android-arm64", wf)

    def test_pc_builds_run_one_at_a_time(self):
        # D-035: Windows and Android builds share the PC's memory; never both at once.
        for name, label in (("build-windows.yml", "windows-x64:"), ("build-android.yml", "android-arm64:")):
            job = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8").split(label)[1]
            self.assertIn("concurrency:\n      group: sektonova-build-pc\n      cancel-in-progress: false", job, name)
        script = (ROOT / "scripts" / "pc-build.ps1").read_text(encoding="utf-8")
        self.assertIn("'None')", script)  # exclusive lock handle
        self.assertIn("Get-ActiveBuilds", script)  # refuses while a build is queued or running on GitHub
        self.assertIn("$ollamaApp = 'ollama-engine'", script)
        finally_part = script.split("} finally {")[1]
        self.assertIn("pm2 start $ollamaApp", finally_part)  # Kamil's AI comes back even after a failed build
        self.assertIn("wsl --terminate $distro", finally_part)  # the Android runner stops after the build
        self.assertIn("$distro = 'Ubuntu'", script)
        # Owner 2026-11-21: never stop all of WSL, it also stops Docker Desktop (T-Pros database).
        code_lines = [l for l in script.splitlines() if not l.lstrip().startswith(("#", "-"))]
        self.assertFalse([l for l in code_lines if "--shutdown" in l])

    def test_android_job_runs_on_the_wsl_runner(self):
        # D-034: the long Android job runs in WSL Ubuntu on our PC; no step may need sudo or the hosted image.
        wf = (ROOT / ".github" / "workflows" / "build-android.yml").read_text(encoding="utf-8")
        job = wf.split("android-arm64:")[1]
        self.assertIn("runs-on: [self-hosted, Linux, X64]", job)
        self.assertNotIn("sudo", job)
        self.assertNotIn("/usr/local/lib/android", job)
        self.assertNotIn("/opt/artifacts", job)
        self.assertNotIn("x-gha", wf)
        self.assertNotIn("rust-cache", job)  # target dir is kept on the machine instead
        self.assertIn("Flutter patch already applied", job)  # SDK persists between runs
        self.assertIn('ln -sfn "$RUNNER_TOOL_CACHE/rd-target-android" rd/target', job)
        self.assertIn("rm -f rd/target", job)
        self.assertIn("BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android: --sysroot=", job)  # host glibc headers break bindgen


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
        prepare.prepare(work, allow_draft=True, region_name="eu", build="customer")
        eu = prepare.load_region("eu")
        settings = work / "src" / "sektora_settings.json"
        self.assertEqual(json.loads(settings.read_text(encoding="utf-8")), prepare.resolve_settings(SETTINGS, eu))
        config = (work / "libs" / "hbb_common" / "src" / "config.rs").read_text(encoding="utf-8")
        self.assertIn(f'pub const RENDEZVOUS_SERVERS: &[&str] = &["{eu["server"]}"];', config)
        self.assertIn(f'pub const RS_PUB_KEY: &str = "{eu["key"]}";', config)
        self.assertNotIn("@SEKTORA_", config)
        self.assertIn("pub const SEKTORA_STAFF: bool = false;", config)  # customer keeps the MAC-derived ID
        labels = (work / "flutter" / "lib" / "desktop" / "widgets" / "sektora_kvkk_text.dart").read_text(encoding="utf-8")
        self.assertIn("const String kSektoraConsentCheckbox =", labels)
        self.assertIn("I have read and understood the privacy notice.", labels)
        common = (work / "src" / "common.rs").read_text(encoding="utf-8")
        self.assertIn('include_str!("sektora_settings.json")', common)
        page = (work / "flutter" / "lib" / "desktop" / "pages" / "server_page.dart").read_text(encoding="utf-8")
        self.assertIn("SektoraKvkkConsent(builder: (consented)", page)
        self.assertEqual(page.count("if (!consented) return;"), 2)
        # Install renames rustdesk.exe to SektoNovaConnect.exe (hand test 2026-11-10: exit code 9059 without it).
        windows = (work / "src" / "platform" / "windows.rs").read_text(encoding="utf-8")
        self.assertEqual(windows.count("{copy_exe}\n{rename_exe}\n"), 2)
        # Upstream f4c0b13df7: no named-pipe installer handoff (0x800700E8 on a customer PC with antivirus, 2026-11-10).
        self.assertFalse((work / "src" / "platform" / "windows" / "installer_handoff" / "gate.rs").exists())
        # A renamed exe ("...host=other.server,key=....exe") must not override the compiled-in server.
        self.assertIn('bail!("server settings from the exe name are disabled")', windows)
        # D-029 operator gate: compiled in with the region's key, checked on both login paths
        gate = (work / "src" / "sektora_gate.rs").read_text(encoding="utf-8")
        self.assertIn(f'const GATE_PUBLIC_KEY: &str = "{eu["gate_key"]}";', gate)
        self.assertIn("mod sektora_gate;", (work / "src" / "lib.rs").read_text(encoding="utf-8"))
        conn = (work / "src" / "server" / "connection.rs").read_text(encoding="utf-8")
        self.assertEqual(conn.count("if !self.check_sektora_operator(&lr).await {"), 2)
        # mfx-dispatch uses a local patch, no download from a github.com commit URL (HTTP 429 in CI 2026-11-10).
        port = work / "res" / "vcpkg" / "mfx-dispatch"
        self.assertNotIn("vcpkg_download_distfile", (port / "portfile.cmake").read_text(encoding="utf-8"))
        self.assertTrue((port / "fix-missing-cstdint-import.patch").is_file())
        self.assertTrue((work / "flutter" / "lib" / "desktop" / "widgets" / "sektora_kvkk_text.dart").is_file())
        # D-039 (K56): About names the product, the licence and the public source; 2FA entry has our name.
        about = (work / "flutter" / "lib" / "desktop" / "pages" / "desktop_setting_page.dart").read_text(encoding="utf-8")
        self.assertIn("launchUrlString('https://github.com/hnfcnr/sektonova-connect')", about)
        self.assertIn("GNU AGPL-3.0", about)
        self.assertNotIn("translate('About RustDesk')", about)
        auth = (work / "src" / "auth_2fa.rs").read_text(encoding="utf-8")
        self.assertIn('const ISSUER: &str = "SektoNova Connect";', auth)
        self.assertIn('format!("{} Personel", ISSUER)', auth)

    def test_staff_build_compiles_in_its_flag_password_length_and_icons(self):
        work = ROOT / ".cache" / "rustdesk"
        eu = prepare.load_region("eu")
        try:
            prepare.prepare(work, allow_draft=True, region_name="eu", build="staff")
            staff = (work / "src" / "sektora_staff.rs").read_text(encoding="utf-8")
            self.assertIn("pub const STAFF: bool = true;", staff)
            self.assertIn("mod sektora_staff;", (work / "src" / "lib.rs").read_text(encoding="utf-8"))
            config = (work / "libs" / "hbb_common" / "src" / "config.rs").read_text(encoding="utf-8")
            self.assertIn("pub const SEKTORA_MIN_PASSWORD_LEN: usize = 16;", config)
            # D-037: another ID than the customer build on the same computer, old installs move off the MAC ID
            self.assertIn("pub const SEKTORA_STAFF: bool = true;", config)
            self.assertIn("let id = if SEKTORA_STAFF { sektora_staff_id(id) } else { id };", config)
            self.assertIn("sektora_staff_id_upgrade(&id, sektora_mac_id())", config)
            self.assertNotIn("@SEKTORA_", config)
            settings = json.loads((work / "src" / "sektora_settings.json").read_text(encoding="utf-8"))
            self.assertEqual(settings, prepare.resolve_settings(prepare.build_settings("staff"), eu))
            dart = (work / "flutter" / "lib" / "desktop" / "widgets" / "sektora_kvkk_text.dart").read_text(encoding="utf-8")
            self.assertIn("const int kSektoraMinPasswordLength = 16;", dart)
            home = (work / "flutter" / "lib" / "desktop" / "pages" / "desktop_home_page.dart").read_text(encoding="utf-8")
            self.assertIn("MinCharactersValidationRule(kSektoraMinPasswordLength)", home)
            conn = (work / "src" / "server" / "connection.rs").read_text(encoding="utf-8")
            # staff hooks: login admission, computer-wide lock on both failure paths, Windows lock on session end
            self.assertIn("return self.check_sektora_staff(lr).await;", conn)
            self.assertIn("crate::sektora_staff::locked()", conn)
            self.assertIn("crate::sektora_staff::record_failure()", conn)
            self.assertIn("(self.lock_after_session_end || crate::sektora_staff::STAFF)", conn)
            self.assertEqual((work / "res" / "icon.ico").read_bytes(),
                             (ROOT / "client" / "brand" / "staff" / "icon.ico").read_bytes())
        finally:
            prepare.prepare(work, allow_draft=True, region_name="eu", build="customer")
        self.assertIn("pub const STAFF: bool = false;", (work / "src" / "sektora_staff.rs").read_text(encoding="utf-8"))

    def test_android_build_has_its_own_id_name_link_scheme_and_icons(self):
        work = ROOT / ".cache" / "rustdesk"
        try:
            prepare.prepare(work, allow_draft=True, region_name="eu", build="android")
            app = work / "flutter" / "android" / "app"
            self.assertIn('applicationId "com.sektonova.connect"', (app / "build.gradle").read_text(encoding="utf-8"))
            manifest = (app / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
            self.assertIn('android:label="SektoNova Connect"', manifest)
            self.assertIn('<data android:scheme="sektonovaconnect" />', manifest)
            self.assertNotIn('android:scheme="rustdesk"', manifest)
            # D-037: controller only, nothing that lets the phone itself be controlled (Play Protect block)
            for name in ("InputService", "MainService", "FloatingWindowService", "BootReceiver"):
                self.assertNotIn(f'android:name=".{name}"', manifest)
            self.assertNotIn("BIND_ACCESSIBILITY_SERVICE", manifest)
            for name in prepare.ANDROID_REMOVED_PERMISSIONS:
                self.assertIn(f'android:name="android.permission.{name}" tools:node="remove"', manifest)
            self.assertIn('<uses-permission android:name="android.permission.INTERNET" />', manifest)
            self.assertIn('android:name=".MainActivity"', manifest)
            ET.fromstring(manifest)  # still well-formed XML
            strings = (app / "src" / "main" / "res" / "values" / "strings.xml").read_text(encoding="utf-8")
            self.assertIn('<string name="app_name">SektoNova Connect</string>', strings)
            icon = "mipmap-xxxhdpi/ic_launcher.png"
            self.assertEqual((app / "src" / "main" / "res" / icon).read_bytes(),
                             (ROOT / "client" / "brand" / "android" / icon).read_bytes())
            settings = json.loads((work / "src" / "sektora_settings.json").read_text(encoding="utf-8"))
            self.assertEqual(settings["conn-type"], "outgoing")
        finally:
            prepare.prepare(work, allow_draft=True, region_name="eu", build="customer")

    def test_sektora_icons_and_logos_replace_rustdesk_ones(self):
        work = ROOT / ".cache" / "rustdesk"
        prepare.prepare(work, allow_draft=True, region_name="eu", build="customer")
        for name, targets in prepare.BRAND_FILES.items():
            expected = (ROOT / "client" / "brand" / "customer" / name).read_bytes()
            for target in targets:
                self.assertEqual((work / target).read_bytes(), expected, target)


if __name__ == "__main__":
    unittest.main()
