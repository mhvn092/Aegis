#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$DistDir = Join-Path $Root "dist"
$InstallBin = "C:\Program Files\Aegis\bin"
$DataDir = "C:\ProgramData\Aegis"

if (-not (Test-Path (Join-Path $DistDir "AegisCore.exe"))) {
    throw "dist\AegisCore.exe not found. Run scripts\build.ps1 first."
}
if (-not (Test-Path (Join-Path $DistDir "WinDivert.dll")) -or -not (Test-Path (Join-Path $DistDir "WinDivert64.sys"))) {
    throw "WinDivert.dll / WinDivert64.sys missing in $DistDir. Place WinDivert 2.2 x64 files in third_party\windivert and rebuild."
}

Write-Host "[1/6] Adding Windows Defender path exclusions for C:\Program Files\Aegis..."
try {
    Add-MpPreference -ExclusionPath "C:\Program Files\Aegis" -ErrorAction SilentlyContinue
} catch {}

Write-Host "[2/6] Copying binaries to $InstallBin..."
New-Item -ItemType Directory -Force -Path $InstallBin | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
Copy-Item (Join-Path $DistDir "*") $InstallBin -Force

Write-Host "[3/6] Generating single-use Emergency Code and enrolling present VPN/proxy cores..."
& (Join-Path $InstallBin "aegis-rescue.exe") --init-install
if ($LASTEXITCODE -ne 0) { throw "Initialization failed." }

Write-Host "[4/6] Registering AegisSentinel and AegisCore Windows Services..."
$sentinelExe = "`"$InstallBin\AegisSentinel.exe`""
$coreExe = "`"$InstallBin\AegisCore.exe`""

foreach ($svcName in @("AegisSentinel", "AegisCore")) {
    $existing = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($existing) {
        sc.exe stop $svcName | Out-Null
        sc.exe delete $svcName | Out-Null
        Start-Sleep -Seconds 1
    }
}

New-Service -Name "AegisSentinel" -BinaryPathName $sentinelExe -DisplayName "Project AEGIS Sentinel" -StartupType Automatic -Description "AEGIS state machine, WFP gate, failover & integrity guard" | Out-Null
New-Service -Name "AegisCore" -BinaryPathName $coreExe -DisplayName "Project AEGIS Core DPI" -StartupType Automatic -Description "AEGIS WinDivert VPN/proxy-aware packet inspection engine" | Out-Null

sc.exe failure AegisSentinel reset= 86400 actions= restart/0/restart/1000/restart/5000 | Out-Null
sc.exe failure AegisCore reset= 86400 actions= restart/0/restart/1000/restart/5000 | Out-Null
sc.exe failureflag AegisSentinel 1 | Out-Null
sc.exe failureflag AegisCore 1 | Out-Null

Write-Host "[5/6] Adding $InstallBin to System PATH..."
$curPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($curPath -notlike "*$InstallBin*") {
    [Environment]::SetEnvironmentVariable("Path", "$curPath;$InstallBin", "Machine")
}

Write-Host "[6/6] Starting services in OBSERVE mode (48h rollout check)..."
Start-Service AegisSentinel
Start-Sleep -Seconds 1
Start-Service AegisCore

Write-Host "`nInstalled! AEGIS is running in OBSERVE mode (nothing blocked yet)."
Write-Host "1. Test your VPNs/proxies + YouTube with: aegis vpn-check"
Write-Host "2. Review verdicts with: aegis log"
Write-Host "3. When ready, enable blocking with: aegis enforce"
