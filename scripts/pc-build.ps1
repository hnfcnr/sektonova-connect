<#
Runs one SektoNovaConnect build on this PC's self-hosted runners (D-035, docs/self-hosted-runner.md).

Every PC build goes through this script:
  - only one build at a time (a lock on this PC plus a check for queued or running builds on GitHub;
    the workflows also share the concurrency group "sektonova-build-pc"),
  - Kamil's local AI (PM2 process ollama-engine, its llama-server runner needs ~6-14 GB) is stopped
    for the build and started again afterwards,
  - windows: the Ubuntu distro is stopped first (rustc ran out of memory with WSL running),
    android: the WSL runner is started for the build and the Ubuntu distro is stopped afterwards,
  - never 'wsl --shutdown': it also stops Docker Desktop's VM, which runs the T-Pros database 24/7,
  - the artifacts of a green run are downloaded to dist\pc-build-<target>-<region>-<run id>.

Example (takes up to ~2 hours, run it in the background):
  cd D:\SektoNovaConnect; .\scripts\pc-build.ps1 -Target android -Region eu
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('windows', 'android')][string]$Target,
    [Parameter(Mandatory = $true)][ValidateSet('eu', 'tr')][string]$Region,
    # windows only: customer = attended client, staff = SektoNovaConnectPersonel (D-031)
    [ValidateSet('customer', 'staff')][string]$Build = 'customer',
    # windows only: refuse the draft KVKK text (customer release builds)
    [switch]$FinalKvkk
)

$ErrorActionPreference = 'Stop'
$repo = 'hnfcnr/SektoNovaConnect'
$workflows = @{ windows = 'build-windows.yml'; android = 'build-android.yml' }
$distro = 'Ubuntu'
$ollamaApp = 'ollama-engine'
$root = Split-Path -Parent $PSScriptRoot

function Write-Step([string]$text) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $text) }

function Invoke-Native([string]$exe, [string[]]$arguments) {
    $out = & $exe @arguments
    if ($LASTEXITCODE -ne 0) { throw "$exe $($arguments -join ' ') failed with exit code $LASTEXITCODE" }
    return $out
}

function Get-ActiveBuilds {
    $active = @()
    foreach ($wf in $workflows.Values) {
        foreach ($status in 'queued', 'in_progress', 'waiting', 'pending') {
            $json = Invoke-Native 'gh' @('run', 'list', '-R', $repo, '-w', $wf, '-s', $status, '-L', '5', '--json', 'databaseId,workflowName')
            # Windows PowerShell 5.1 passes a JSON array down the pipeline as one object; foreach unrolls it.
            foreach ($run in ($json | ConvertFrom-Json)) { $active += $run }
        }
    }
    return $active
}

function Test-OllamaOnline {
    # pm2 jlist has duplicate env keys (username/USERNAME) that Windows PowerShell's JSON parser rejects;
    # pm2 pid prints the process id while the app runs, 0 or nothing otherwise.
    $procId = ((Invoke-Native 'pm2' @('pid', $ollamaApp)) -join '').Trim()
    return ($procId -match '^\d+$') -and ([int]$procId -gt 0)
}

# 1. One build at a time on this PC. The lock is an open file handle: it goes away if this process dies.
$lockDir = Join-Path $env:LOCALAPPDATA 'SektoNovaConnect'
New-Item -ItemType Directory -Force -Path $lockDir | Out-Null
$lockPath = Join-Path $lockDir 'pc-build.lock'
try {
    $lock = [System.IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None')
} catch {
    throw "Another PC build is running (lock $lockPath is held). Wait for it to finish."
}

$ollamaWasOnline = $false
$startedRunner = $false
try {
    $active = Get-ActiveBuilds
    if ($active.Count -gt 0) {
        $ids = ($active | ForEach-Object { "$($_.workflowName) $($_.databaseId)" }) -join ', '
        throw "A build is already queued or running on GitHub: $ids. Wait for it to finish."
    }

    # 2. Pause Kamil's local AI for the build.
    $ollamaWasOnline = Test-OllamaOnline
    if ($ollamaWasOnline) {
        Write-Step "Stopping Kamil's local AI ($ollamaApp)"
        Invoke-Native 'pm2' @('stop', $ollamaApp) | Out-Null
    }
    # PM2 stop on Windows can leave child processes alive (Kamil state.md 6g); stop leftover model runners.
    Get-Process -Name 'llama-server', 'ollama' -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Step "Stopping leftover $($_.Name) (pid $($_.Id))"
        Stop-Process -Id $_.Id -Force
    }

    # 3. WSL: off for the Windows build, runner on for the Android build.
    if ($Target -eq 'windows') {
        # Only Ubuntu: 'wsl --shutdown' would also stop Docker Desktop (T-Pros database, owner 2026-11-21).
        Write-Step "Stopping the WSL distro $distro (memory for rustc)"
        & wsl --terminate $distro *> $null
        if ($LASTEXITCODE -ne 0) { Write-Warning "wsl --terminate $distro exit $LASTEXITCODE; rustc may run short of memory." }
    } else {
        $before = [int](Invoke-Native 'wsl' @('-d', $distro, '--', 'bash', '-c', 'touch ~/actions-runner/run.log; wc -l < ~/actions-runner/run.log'))
        Write-Step 'Starting the WSL Android runner'
        Start-Process -FilePath 'wsl' -WindowStyle Hidden -ArgumentList "-d $distro -- bash -c `"cd ~/actions-runner && ./run.sh >> run.log 2>&1`""
        $startedRunner = $true
        $deadline = (Get-Date).AddSeconds(90)
        do {
            Start-Sleep -Seconds 5
            $newLines = Invoke-Native 'wsl' @('-d', $distro, '--', 'bash', '-c', "tail -n +$($before + 1) ~/actions-runner/run.log")
            $listening = ($newLines -join "`n") -match 'Listening for Jobs'
        } until ($listening -or (Get-Date) -gt $deadline)
        if (-not $listening) { throw 'The WSL runner did not report "Listening for Jobs" within 90 s (see ~/actions-runner/run.log in WSL).' }
    }

    # 4. Start the build and wait for it.
    $wf = $workflows[$Target]
    $runArgs = @('workflow', 'run', $wf, '-R', $repo, '-f', "region=$Region")
    if ($Target -eq 'windows') {
        $runArgs += @('-f', "build=$Build", '-f', "allow-draft-kvkk=$((-not $FinalKvkk).ToString().ToLower())")
    }
    $since = (Get-Date).ToUniversalTime().AddSeconds(-5)
    Write-Step "Starting $wf (region $Region$(if ($Target -eq 'windows') { ", build $Build" }))"
    Invoke-Native 'gh' $runArgs | Out-Null
    $runId = $null
    for ($i = 0; $i -lt 24 -and -not $runId; $i++) {
        Start-Sleep -Seconds 5
        $runs = (Invoke-Native 'gh' @('run', 'list', '-R', $repo, '-w', $wf, '-e', 'workflow_dispatch', '-L', '5', '--json', 'databaseId,createdAt')) | ConvertFrom-Json
        $mine = @($runs | Where-Object { ([datetime]$_.createdAt).ToUniversalTime() -ge $since } | Sort-Object createdAt)
        if ($mine.Count -gt 0) { $runId = $mine[0].databaseId }
    }
    if (-not $runId) { throw "Started $wf but could not find its run on GitHub within 2 minutes." }
    Write-Step "Run https://github.com/$repo/actions/runs/$runId"

    & gh run watch $runId -R $repo --exit-status --interval 60 *> $null
    $watchExit = $LASTEXITCODE
    $jobs = (Invoke-Native 'gh' @('run', 'view', $runId, '-R', $repo, '--json', 'jobs')) | ConvertFrom-Json
    foreach ($job in $jobs.jobs) { Write-Step "$($job.name): $($job.conclusion)" }
    if ($watchExit -ne 0) { throw "Build $runId failed (gh run watch exit $watchExit). Logs: gh run view $runId -R $repo --log-failed" }

    # 5. Download the artifacts of the green run.
    $dest = Join-Path $root "dist\pc-build-$Target-$Region-$runId"
    $artifacts = if ($Target -eq 'windows') { @('-p', '*installer*') } else { @() }
    Invoke-Native 'gh' (@('run', 'download', $runId, '-R', $repo, '-D', $dest) + $artifacts) | Out-Null
    Get-ChildItem -Recurse -File $dest | ForEach-Object {
        Write-Step ("{0} {1} B sha256 {2}" -f $_.FullName, $_.Length, (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())
    }
    Write-Step 'Build OK'
} finally {
    if ($startedRunner) {
        Write-Step "Stopping the WSL distro $distro (stops the Android runner)"
        & wsl --terminate $distro *> $null
        if ($LASTEXITCODE -ne 0) { Write-Warning "wsl --terminate $distro exit $LASTEXITCODE; stop it by hand." }
    }
    if ($ollamaWasOnline) {
        Write-Step "Starting Kamil's local AI again ($ollamaApp)"
        & pm2 start $ollamaApp *> $null
        if ($LASTEXITCODE -ne 0) { Write-Warning "pm2 start $ollamaApp failed (exit $LASTEXITCODE); start it by hand." }
    }
    $lock.Dispose()
}
