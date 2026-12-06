#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $Root "dist"
$InstallBin = "C:\Program Files\Aegis\bin"
$AegisExe = Join-Path $InstallBin "aegis.exe"

if (-not (Test-Path (Join-Path $DistDir "AegisCore.exe"))) {
    throw "dist\AegisCore.exe not found. Run scripts\build.ps1 first."
}

if (Test-Path $AegisExe) {
    $statusOut = & $AegisExe status 2>$null | Out-String
    if ($statusOut -and ($statusOut -notmatch "Network Mode\s*:\s*OBSERVE") -and ($statusOut -notmatch "Unseal State\s*:\s*UNSEALED")) {
        throw "AEGIS is currently enforced & SEALED. Unseal or use aegis-rescue.exe before updating."
    }
}

Write-Host "[1/4] Unlocking service DACLs and stopping AEGIS services..."
sc.exe sdset AegisSentinel "D:(A;;GA;;;SY)(A;;GA;;;BA)" | Out-Null
sc.exe sdset AegisCore "D:(A;;GA;;;SY)(A;;GA;;;BA)" | Out-Null

Stop-Service AegisCore -Force -ErrorAction SilentlyContinue
Stop-Service AegisSentinel -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1
Get-Process AegisCore, AegisSentinel -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host "[2/4] Updating binaries in $InstallBin..."
Remove-Item (Join-Path $InstallBin "AegisCore.exe.repair.tmp") -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $DistDir "*") $InstallBin -Force

Write-Host "[3/4] Starting AegisSentinel and AegisCore..."
Start-Service AegisSentinel
Start-Sleep -Seconds 1
Start-Service AegisCore
Start-Sleep -Seconds 2

Write-Host "[4/4] Live status:"
& $AegisExe status
