# Self-hosted Windows build runner (D-033)

The `windows-x64` job of `.github/workflows/build-windows.yml` runs on our own Windows PC
(`runs-on: [self-hosted, Windows, X64]`). The `android-arm64` job runs in WSL on the same PC (see below).
The short `checks` and `bridge` jobs (~8 min per workflow) still run on GitHub-hosted Linux runners and use Actions minutes.

## One-time setup (run by the user, PowerShell as administrator)

1. Developer Mode on: Settings > System > For developers > Developer Mode. Flutter's Windows build
   creates symlinks for plugins; the runner service account cannot do that otherwise.
2. Visual Studio 2022 Build Tools with the C++ workload. Flutter 3.24.5 generates
   "Visual Studio 17 2022" CMake projects; Build Tools 2026 alone is not expected to work (not tested).
   ```powershell
   cd D:\; winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```
3. Runner: github.com/hnfcnr/SektoNovaConnect > Settings > Actions > Runners > New self-hosted runner >
   Windows x64. Run the page's download commands in `D:\actions-runner` (short path, Rust/Flutter paths are deep).
   Configure as a Windows service (no console window, starts with Windows) with the page's one-time token:
   ```powershell
   cd D:\actions-runner; .\config.cmd --url https://github.com/hnfcnr/SektoNovaConnect --token <TOKEN_FROM_PAGE> --name sektonova-build-pc --runasservice --unattended
   ```
   Default labels `self-hosted, Windows, X64` match the workflow. The service runs as NETWORK SERVICE.

Needs on the machine: Git for Windows, Python 3 (`python.exe`) on the machine PATH, 7-Zip in Program Files (`winget install 7zip.7zip --scope machine`) (jq 1.7.1 is downloaded by the job, checksum pinned). The job's first step puts Git bash
ahead of WSL's `bash.exe` and adds a `python3` shim. Rust (rustup), LLVM, Flutter and vcpkg are installed by the
job itself under `D:\actions-runner\_work\_tool` and reused by later runs (first run is slow, ~40 GB disk).

## Running a build

Always through `scripts/pc-build.ps1` (D-035), never from the GitHub page:
```powershell
cd D:\SektoNovaConnect; .\scripts\pc-build.ps1 -Target windows -Region eu -Build customer
```
```powershell
cd D:\SektoNovaConnect; .\scripts\pc-build.ps1 -Target android -Region eu
```
The script refuses to start while another build is queued or running, stops Kamil's local AI
(PM2 `ollama-engine` and its `llama-server`) and starts it again at the end (also after a failure),
shuts WSL down for a Windows build, starts the WSL runner for an Android build and shuts WSL down afterwards,
waits for the run and downloads a green run's artifacts to `dist\pc-build-<target>-<region>-<run id>`.
Both self-hosted jobs also share the GitHub concurrency group `sektonova-build-pc`: a second build waits
(only one can wait; a third cancels the waiting one). WSL shutdown also stops Docker Desktop.
The PC must be on and awake for the whole build. Why: with WSL (~16 GB) and llama-server (~14 GB) running,
rustc ran out of memory twice. The test step uses `cargo test -j 6` for the same reason.

## Android runner in WSL (D-034)

The `android-arm64` job of `.github/workflows/build-android.yml` runs in WSL Ubuntu on the same PC
(`runs-on: [self-hosted, Linux, X64]`, runner name `sektonova-android-wsl`, folder `~/actions-runner` in WSL).
The job never uses sudo; everything below is installed once.

1. Packages (as root, no password needed for `wsl -u root`):
   ```powershell
   cd D:\; wsl -d Ubuntu -u root -- apt-get install -y clang cmake curl gcc-multilib git g++ g++-multilib jq libc6-dev libclang-dev libssl-dev llvm-dev nasm ninja-build openjdk-17-jdk-headless pkg-config unzip wget zip xz-utils
   ```
2. Android SDK in `~/android-sdk`: command-line tools 23.0 (`commandlinetools-linux-16111833_latest.zip`, SHA-1
   `e025545c62a8e64c7559119566a569fb1dec5f60` from Google's repository2-3.xml) unpacked to `cmdline-tools/latest`,
   licenses accepted (approved by the user 2026-11-20), `platforms;android-36` and `platform-tools` installed.
   Gradle downloads further SDK parts itself.
3. Runner v2.338.2 linux-x64 (SHA-256 `baebf204...7c40` from the release notes) configured with
   `./config.sh --url https://github.com/hnfcnr/SektoNovaConnect --token <TOKEN> --name sektonova-android-wsl --unattended`.

The runner is not a service: WSL would stop when idle, and it must stay off during Windows builds (memory).
`scripts/pc-build.ps1` starts and stops it. By hand (hidden, log in `~/actions-runner/run.log`):
```powershell
cd D:\; Start-Process wsl -ArgumentList '-d Ubuntu -- bash -c "cd ~/actions-runner && ./run.sh >> run.log 2>&1"' -WindowStyle Hidden
```
```powershell
cd D:\; wsl --terminate Ubuntu
```
Never `wsl --shutdown`: it also stops Docker Desktop's VM, which runs the T-Pros database 24/7 (owner, 2026-11-21).
Run Windows and Android builds one after another, never together. Rust uses 8 jobs (`CARGO_BUILD_JOBS`).
NDK, Flutter, vcpkg, the Rust target folder and the vcpkg binary cache live in `~/actions-runner/_work/_tool`.

## Removing it

```powershell
cd D:\actions-runner; .\config.cmd remove --token <REMOVE_TOKEN_FROM_PAGE>
```
Then set `runs-on: windows-2022` again to go back to hosted runners.
