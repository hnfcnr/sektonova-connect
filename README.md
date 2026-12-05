# SektoNova Connect (earlier name SektoraConnect) - source of the builds of 2026-11-10

This branch holds the source of the SektoraConnect Windows client builds made on 2026-11-10 (internal commit
ba096c8), which were distributed before the current version. It is a modified build of
[RustDesk](https://github.com/rustdesk/rustdesk) 1.5.1, licensed under the GNU Affero General Public License v3.0
(see `LICENSE`). The current source is on the `main` branch.

`client/prepare.py` applies the patches in `client/patches` to the pinned upstream commits in `client/upstream.json`.
