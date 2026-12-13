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
    if ($statusOut -and ($statusOut -notmatch "Network Mode\s*:\s*(OBSERVE|MAINTENANCE)") -and ($statusOut -notmatch "Unseal State\s*:\s*UNSEALED")) {
        throw "AEGIS is currently enforced & SEALED. Unseal or use aegis-rescue.exe before updating."
    }
}

Write-Host "[1/4] Disabling auto-restart and stopping AEGIS services..."
foreach ($svcName in @("AegisSentinel", "AegisCore")) {
    sc.exe sdset $svcName "D:(A;;GA;;;SY)(A;;GA;;;BA)" | Out-Null
    sc.exe failureflag $svcName 0 | Out-Null
    sc.exe config $svcName start= disabled | Out-Null
}
sc.exe stop AegisSentinel | Out-Null
sc.exe stop AegisCore | Out-Null
sc.exe stop WinDivert | Out-Null

$deadline = (Get-Date).AddSeconds(8)
while ((Get-Date) -lt $deadline) {
    $alive = Get-Process AegisCore, AegisSentinel -ErrorAction SilentlyContinue
    if (-not $alive) { break }
    Start-Sleep -Milliseconds 300
}
Get-Process aegis, aegis-rescue, AegisCore, AegisSentinel -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host "[2/4] Updating binaries in $InstallBin..."
Remove-Item (Join-Path $InstallBin "AegisCore.exe.repair.tmp") -Force -ErrorAction SilentlyContinue
foreach ($item in (Get-ChildItem $DistDir -File)) {
    $dest = Join-Path $InstallBin $item.Name
    for ($try = 1; $try -le 5; $try++) {
        try {
            Copy-Item $item.FullName $dest -Force
            break
        } catch {
            if ($try -eq 5) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
}

& (Join-Path $InstallBin "aegis-rescue.exe") --sync-tunnels

Write-Host "[3/4] Restoring auto-start/recovery and starting services..."
sc.exe config WinDivert start= demand 2>$null | Out-Null
foreach ($svcName in @("AegisSentinel", "AegisCore")) {
    sc.exe config $svcName start= auto | Out-Null
    sc.exe failure $svcName reset= 86400 actions= restart/0/restart/1000/restart/5000 | Out-Null
    sc.exe failureflag $svcName 1 | Out-Null
}
Start-Service AegisSentinel
Start-Sleep -Seconds 1
Start-Service AegisCore
Start-Sleep -Seconds 2

Write-Host "[4/4] Live status:"
& $AegisExe status
