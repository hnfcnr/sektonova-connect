"""Prepare a SektoNovaConnect client source tree from pinned upstream RustDesk.

Usage:
    python client/prepare.py <workdir> --region <eu|tr> --build <customer|staff|android> [--allow-draft-kvkk]

Clones (or reuses) RustDesk and hbb_common at the commits pinned in client/upstream.json,
resets them to those commits, applies client/patches/*.patch and copies the Sektora files in.
The result in <workdir> is ready for the upstream build (build.py --flutter).

--region: entry of client/regions.json (D-025). Its server and key are compiled in (they replace the
@SEKTORA_SERVER@ / @SEKTORA_KEY@ tokens in hbb_common.patch and sektora-settings.json); its consent
document and labels are shown in the accept window.
--build: customer = attended support for customers (consent click + operator gate, D-029); staff =
SektoNovaConnectPersonel for SektoNova staff's own computers (D-031): unattended with a long permanent password and
2FA, sektora-settings-staff.json merged over the customer settings, staff icons. Never give it to customers.
android = the SektoNovaConnect phone/tablet app (D-031 phase 3): controls computers only (conn-type outgoing,
sektora-settings-android.json), own application id, sektonovaconnect:// links, SektoNova launcher icons.
--allow-draft-kvkk: accept a consent text that still has placeholders ([DOLDURULACAK] / [TO BE FILLED]).
Only for internal test builds; customer builds must not use it.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLIENT = ROOT / "client"
KVKK_DOC = ROOT / "docs" / "kvkk-onay-metni.md"
PLACEHOLDER = "[DOLDURULACAK]"
SERVER_TOKEN = "@SEKTORA_SERVER@"
KEY_TOKEN = "@SEKTORA_KEY@"
GATE_KEY_TOKEN = "@SEKTORA_GATE_KEY@"
STAFF_TOKEN = "@SEKTORA_STAFF@"
MIN_PASSWORD_TOKEN = "@SEKTORA_MIN_PASSWORD_LEN@"
# min_password: shortest permanent password (hbb_common set_permanent_password + the Flutter dialog rule).
# Customers cannot set one at all (disable-change-permanent-password); 8 is upstream's dialog rule.
BUILDS = {
    "customer": {"staff": False, "min_password": 8, "app_name": "SektoNovaConnect", "settings": None, "brand": "customer"},
    "staff": {"staff": True, "min_password": 16, "app_name": "SektoNovaConnectPersonel",
              "settings": "sektora-settings-staff.json", "brand": "staff"},
    "android": {"staff": False, "min_password": 8, "app_name": "SektoNovaConnect", "label": "SektoNova Connect",
                "settings": "sektora-settings-android.json", "brand": "customer"},
}
ANDROID_APP_ID = "com.sektonova.connect"
LABEL_KEYS = ("title", "intro", "read", "checkbox", "close")
# client/brand/<build>/<file> -> RustDesk paths it replaces (logo_*.png are read by common.dart _Logo).
BRAND_FILES = {
    "icon.ico": ["res/icon.ico", "flutter/windows/runner/resources/app_icon.ico"],
    "tray-icon.ico": ["res/tray-icon.ico"],
    "icon.png": ["res/icon.png", "flutter/assets/icon.png"],
    "logo_light.png": ["flutter/assets/logo_light.png"],
    "logo_dark.png": ["flutter/assets/logo_dark.png"],
}


class PrepareError(Exception):
    pass


def git(*args: str, cwd: Path) -> str:
    result = subprocess.run(
        ["git", "-c", "core.autocrlf=false", *args],
        cwd=cwd, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise PrepareError(f"git {' '.join(args)} failed in {cwd}:\n{result.stderr.strip()}")
    return result.stdout.strip()


def checkout_pinned(repo: str, commit: str, dest: Path) -> None:
    """Make dest an exact, clean checkout of commit (fetching only that commit)."""
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=dest)
        git("remote", "add", "origin", repo, cwd=dest)
    have = subprocess.run(
        ["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=dest, capture_output=True
    ).returncode == 0
    if not have:
        git("fetch", "-q", "--depth", "1", "origin", commit, cwd=dest)
    git("checkout", "-q", "--force", commit, cwd=dest)
    git("clean", "-q", "-fdx", "-e", "libs/hbb_common", cwd=dest)
    head = git("rev-parse", "HEAD", cwd=dest)
    if head != commit:
        raise PrepareError(f"{dest}: HEAD is {head}, expected {commit}")


def load_region(name: str) -> dict:
    regions = json.loads((CLIENT / "regions.json").read_text(encoding="utf-8"))
    region = regions.get(name) if name != "comment" else None
    if not isinstance(region, dict):
        known = ", ".join(k for k in regions if k != "comment")
        raise PrepareError(f"unknown region {name!r}; known: {known}")
    if not region.get("server") or not region.get("key") or not region.get("gate_key"):
        raise PrepareError(f"region {name!r} has no server/key/gate_key yet (client/regions.json); set up its server first")
    missing = [k for k in LABEL_KEYS if not region.get("labels", {}).get(k)]
    if missing:
        raise PrepareError(f"region {name!r} is missing consent labels: {', '.join(missing)}")
    return region


def resolve_settings(settings: dict, region: dict) -> dict:
    """sektora-settings.json with the region's server and key in place of the tokens."""
    out = json.loads(json.dumps(settings))
    ov = out["override-settings"]
    if ov.get("custom-rendezvous-server") != SERVER_TOKEN or ov.get("key") != KEY_TOKEN:
        raise PrepareError("sektora-settings.json must use the server/key tokens; the region sets the values")
    ov["custom-rendezvous-server"] = region["server"]
    ov["key"] = region["key"]
    return out


def build_settings(build: str) -> dict:
    """sektora-settings.json, with the build's own settings file (BUILDS[build]["settings"]) merged over it."""
    if build not in BUILDS:
        raise PrepareError(f"unknown build {build!r}; known: {', '.join(BUILDS)}")
    settings = json.loads((CLIENT / "sektora-settings.json").read_text(encoding="utf-8"))
    if BUILDS[build]["settings"]:
        delta = json.loads((CLIENT / BUILDS[build]["settings"]).read_text(encoding="utf-8"))
        delta.pop("comment", None)
        settings["override-settings"].update(delta.pop("override-settings", {}))
        settings.update(delta)
    if settings["app-name"] != BUILDS[build]["app_name"]:
        raise PrepareError(f"{build} build must be named {BUILDS[build]['app_name']}, settings say {settings['app-name']}")
    return settings


def replace_once(path: Path, token: str, value: str) -> None:
    text = path.read_text(encoding="utf-8")
    if text.count(token) != 1:
        raise PrepareError(f"{path}: expected the token {token} exactly once, found {text.count(token)}")
    path.write_text(text.replace(token, value), encoding="utf-8", newline="\n")


def kvkk_text(doc: str, allow_draft: bool, placeholder: str = PLACEHOLDER) -> str:
    """Sections 1-7 of the consent document as plain text (section 8 is the checkbox itself)."""
    start = doc.find("## 1.")
    end = doc.find("## 8.")
    if start < 0 or end < 0 or end < start:
        raise PrepareError("consent document must contain sections '## 1.' to '## 8.'")
    text = doc[start:end].replace("## ", "").replace("**", "").strip()
    if placeholder in text and not allow_draft:
        raise PrepareError(
            f"consent text still contains {placeholder}; fill the document "
            "or pass --allow-draft-kvkk for an internal test build"
        )
    return text


def dart_string(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("'", "\\'").replace("$", "\\$")
    lines = escaped.split("\n")
    return "\n".join(f"    '{line}\\n'" for line in lines)


def write_kvkk_dart(dest: Path, allow_draft: bool, region: dict, min_password: int) -> None:
    doc = region["consent_doc"]
    text = kvkk_text((ROOT / doc).read_text(encoding="utf-8"), allow_draft, region["placeholder"])
    labels = "".join(
        f"const String kSektoraConsent{k.capitalize()} =\n{dart_string(region['labels'][k])};\n" for k in LABEL_KEYS
    )
    dest.write_text(
        f"// Generated by client/prepare.py from {doc} and client/regions.json. Do not edit.\n"
        "const String kSektoraKvkkText =\n" + dart_string(text) + ";\n" + labels
        + f"const int kSektoraMinPasswordLength = {min_password};\n",
        encoding="utf-8", newline="\n",
    )


def prepare(workdir: Path, allow_draft: bool, region_name: str, build: str) -> None:
    region = load_region(region_name)
    settings = resolve_settings(build_settings(build), region)
    spec = BUILDS[build]
    pins = json.loads((CLIENT / "upstream.json").read_text(encoding="utf-8"))
    rd, hc = pins["rustdesk"], pins["hbb_common"]
    checkout_pinned(rd["repo"], rd["commit"], workdir)
    hbb = workdir / "libs" / "hbb_common"
    checkout_pinned(hc["repo"], hc["commit"], hbb)

    git("apply", "--whitespace=nowarn", str(CLIENT / "patches" / "rustdesk.patch"), cwd=workdir)
    # Upstream fix after 1.5.1 (rustdesk f4c0b13df7, #16889): antivirus (F-Secure) closes the installer's
    # named-pipe handoff, install fails with 0x800700E8. Drop this patch when the pin moves past it.
    git("apply", "--whitespace=nowarn", str(CLIENT / "patches" / "rustdesk-upstream-f4c0b13df7.patch"), cwd=workdir)
    git("apply", "--whitespace=nowarn", str(CLIENT / "patches" / "hbb_common.patch"), cwd=hbb)
    replace_once(hbb / "src" / "config.rs", SERVER_TOKEN, region["server"])
    replace_once(hbb / "src" / "config.rs", KEY_TOKEN, region["key"])
    replace_once(hbb / "src" / "config.rs", MIN_PASSWORD_TOKEN, str(spec["min_password"]))
    # D-037: the staff build takes another ID than the customer build on the same computer.
    replace_once(hbb / "src" / "config.rs", STAFF_TOKEN, "true" if spec["staff"] else "false")

    # Operator gate (D-029): checks every incoming login with the region server before the consent window.
    gate = workdir / "src" / "sektora_gate.rs"
    shutil.copyfile(CLIENT / "rust" / "sektora_gate.rs", gate)
    replace_once(gate, GATE_KEY_TOKEN, region["gate_key"])
    # Staff build (D-031): unattended login guarded by password + 2FA + computer-wide lockout instead of the gate.
    staff = workdir / "src" / "sektora_staff.rs"
    shutil.copyfile(CLIENT / "rust" / "sektora_staff.rs", staff)
    replace_once(staff, STAFF_TOKEN, "true" if spec["staff"] else "false")

    (workdir / "src" / "sektora_settings.json").write_text(
        json.dumps(settings, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    widgets = workdir / "flutter" / "lib" / "desktop" / "widgets"
    shutil.copyfile(CLIENT / "flutter" / "sektora_kvkk_consent.dart",
                    widgets / "sektora_kvkk_consent.dart")
    write_kvkk_dart(widgets / "sektora_kvkk_text.dart", allow_draft, region, spec["min_password"])
    # vcpkg overlay patch kept in the repo: GitHub rate-limits anonymous commit .patch downloads (HTTP 429).
    shutil.copyfile(CLIENT / "vcpkg" / "mfx-dispatch" / "fix-missing-cstdint-import.patch",
                    workdir / "res" / "vcpkg" / "mfx-dispatch" / "fix-missing-cstdint-import.patch")
    for name, targets in BRAND_FILES.items():
        for target in targets:
            shutil.copyfile(CLIENT / "brand" / spec["brand"] / name, workdir / target)
    if build == "android":
        prepare_android(workdir, spec["app_name"], spec["label"])


def prepare_android(workdir: Path, app_name: str, label: str) -> None:
    """Own app id (installs next to RustDesk), name, sektonovaconnect:// links (get_uri_prefix = app name), icons."""
    android = workdir / "flutter" / "android" / "app"
    main = android / "src" / "main"
    replace_once(android / "build.gradle", 'applicationId "com.carriez.flutter_hbb"', f'applicationId "{ANDROID_APP_ID}"')
    replace_once(main / "AndroidManifest.xml", 'android:label="RustDesk"', f'android:label="{label}"')
    replace_once(main / "AndroidManifest.xml", '<data android:scheme="rustdesk" />',
                 f'<data android:scheme="{app_name.lower()}" />')
    replace_once(main / "res" / "values" / "strings.xml", '<string name="app_name">RustDesk</string>',
                 f'<string name="app_name">{label}</string>')
    strip_controlled_side(main / "AndroidManifest.xml")
    icons = CLIENT / "brand" / "android"
    for src in icons.glob("mipmap-*/*.png"):
        dest = main / "res" / src.parent.name / src.name
        if not dest.is_file():
            raise PrepareError(f"{dest} not in upstream; check the Android icon set")
        shutil.copyfile(src, dest)


# D-037: the app only controls computers (conn-type outgoing), so the parts that let the phone itself be controlled
# go: Play Protect blocked the sideloaded APK because of them (2026-11-23). tools:node="remove" also drops the
# permission when a library manifest asks for it.
ANDROID_REMOVED_PERMISSIONS = (
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "FOREGROUND_SERVICE_MICROPHONE", "FOREGROUND_SERVICE_SPECIAL_USE", "RECORD_AUDIO", "RECEIVE_BOOT_COMPLETED",
    "SYSTEM_ALERT_WINDOW",
)
# accessibility input, screen/audio capture service, floating window, start on boot
ANDROID_REMOVED_COMPONENTS = (("service", ".InputService"), ("service", ".MainService"),
                              ("service", ".FloatingWindowService"), ("receiver", ".BootReceiver"))


def strip_controlled_side(manifest: Path) -> None:
    text = manifest.read_text(encoding="utf-8")
    for name in ANDROID_REMOVED_PERMISSIONS:
        line = f'<uses-permission android:name="android.permission.{name}" />'
        if text.count(line) != 1:
            raise PrepareError(f"{manifest}: expected {line} exactly once")
        text = text.replace(line, f'<uses-permission android:name="android.permission.{name}" tools:node="remove" />')
    for tag, name in ANDROID_REMOVED_COMPONENTS:
        pattern = re.compile(rf'\n *<{tag}\s+android:name="{re.escape(name)}"(?:[^>]*/>|.*?</{tag}>)', re.S)
        text, count = pattern.subn("", text)
        if count != 1:
            raise PrepareError(f"{manifest}: expected the {tag} {name} exactly once, found {count}")
    manifest.write_text(text, encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("workdir", type=Path)
    parser.add_argument("--region", required=True)
    parser.add_argument("--build", required=True, choices=sorted(BUILDS))
    parser.add_argument("--allow-draft-kvkk", action="store_true")
    args = parser.parse_args()
    try:
        prepare(args.workdir.resolve(), args.allow_draft_kvkk, args.region, args.build)
    except PrepareError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Prepared {BUILDS[args.build]['app_name']} client sources ({args.region}) in {args.workdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
