# SektoNova Connect

Attended remote-support client and server setup used by SektoNova support staff. It is a modified
build of [RustDesk](https://github.com/rustdesk/rustdesk) 1.5.1 and runs against a self-hosted
[rustdesk-server](https://github.com/rustdesk/rustdesk-server) (OSS) 1.1.16.

Licensed under the GNU Affero General Public License v3.0 (see `LICENSE`), like RustDesk itself.

## What is changed compared to RustDesk

- Customer build (`--build customer`): every session must be accepted on the customer's screen after
  ticking a consent box (privacy notice per region: Turkish KVKK text or English GDPR text), and only a
  session started from the support operator page is let in (`client/rust/sektora_gate.rs`). No permanent
  password, no unattended access.
- Staff build (`--build staff`, app name SektoNovaConnectPersonel): for SektoNova staff's own computers;
  unattended with a long permanent password plus 2FA, a computer-wide lock after repeated failures and a
  Windows lock when the session ends (`client/rust/sektora_staff.rs`).
- Android app (`--build android`): controls computers only; the parts that let the phone itself be
  controlled are removed from the manifest.
- Server address, key and the security-relevant options are compiled in and cannot be changed by the
  user (`client/sektora-settings.json`, `client/regions.json`).
- Update checks against rustdesk.com are off.
- Upstream fix f4c0b13df7 (installer handoff closed by antivirus) is backported.

## Layout

- `client/` – pins (`upstream.json`), patches against the pinned RustDesk and hbb_common commits,
  settings, region builds, consent widget, branding, tests. `client/prepare.py <dir> --region <eu|tr>`
  produces a patched source tree; the Windows build runs in `.github/workflows/build-windows.yml`.
- `server/` – Docker Compose setup of rustdesk-server (hbbs/hbbr) and the session audit log
  (`server/audit`, stdlib Python + SQLite) that stores the session and file reports sent by the client.
- `docs/` – privacy notices shown in the client.
- `scripts/public_export.py` – builds this public source tree from the internal repository.

## Build

```bash
python client/prepare.py rd --region eu --build customer
```

then the upstream RustDesk Flutter build (see the workflow for the exact toolchain versions).
