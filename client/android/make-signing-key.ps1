# Creates the SektoNovaConnect Android signing key and stores it as GitHub secrets (D-031 phase 3).
# Run it yourself; the password you type never leaves this PC except as an encrypted GitHub secret.
#
#   cd D:\SektoNovaConnect; powershell -ExecutionPolicy Bypass -File client\android\make-signing-key.ps1
#
# Keep the key file and its password safe (password manager + a backup copy of the .jks file). Every later
# app update must be signed with the same key, otherwise phones refuse to install it over the old app.
param(
    [string]$KeyDir = "$env:USERPROFILE\SektoNovaConnect-android-key",
    [string]$Alias = "sektonovaconnect"
)
$ErrorActionPreference = "Stop"

$keytool = (Get-Command keytool -ErrorAction SilentlyContinue).Source
if (-not $keytool) { throw "keytool not found: install a JDK (17) and run again." }
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw "GitHub CLI (gh) not found." }

$jks = Join-Path $KeyDir "sektonovaconnect-release.jks"
if (Test-Path $jks) { throw "$jks already exists. Use the existing key; never replace it." }
New-Item -ItemType Directory -Force $KeyDir | Out-Null

$p1 = Read-Host "Key password (min 16 characters)" -AsSecureString
$p2 = Read-Host "Repeat the key password" -AsSecureString
$plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1))
$again = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2))
if ($plain -ne $again) { throw "The passwords differ." }
if ($plain.Length -lt 16) { throw "The password must be at least 16 characters." }

# PKCS12 key store: store and key share the password. Valid for 30 years (Android needs a long-lived key).
$env:SC_KEY_PASS = $plain
& $keytool -genkeypair -v -keystore $jks -storetype PKCS12 -alias $Alias -keyalg RSA -keysize 4096 `
    -validity 10950 -dname "CN=SektoNova Connect, O=SektoNova, C=TR" `
    -storepass:env SC_KEY_PASS -keypass:env SC_KEY_PASS
if ($LASTEXITCODE -ne 0) { Remove-Item Env:SC_KEY_PASS; throw "keytool failed." }

$b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($jks))
# --body: PowerShell 5.1 adds a line break when piping text to a program, which would become part of the secret.
gh secret set ANDROID_SIGNING_KEY --body $b64
gh secret set ANDROID_ALIAS --body $Alias
gh secret set ANDROID_KEY_STORE_PASSWORD --body $plain
if ($LASTEXITCODE -ne 0) { Remove-Item Env:SC_KEY_PASS; throw "gh secret set failed; run 'gh auth status' and try again." }
Remove-Item Env:SC_KEY_PASS
$plain = $null; $again = $null

Write-Host ""
Write-Host "Done. Key file: $jks"
Write-Host "Back up this file and keep the password in your password manager."
Write-Host "GitHub secrets set: ANDROID_SIGNING_KEY, ANDROID_ALIAS, ANDROID_KEY_STORE_PASSWORD."
