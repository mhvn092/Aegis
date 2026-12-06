#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$InstallBin = "C:\Program Files\Aegis\bin"
$AegisExe = Join-Path $InstallBin "aegis.exe"

if (Test-Path $AegisExe) {
    $statusOut = & $AegisExe status 2>$null | Out-String
    if ($statusOut -and ($statusOut -notmatch "Unseal State\s*:\s*UNSEALED") -and ($statusOut -notmatch "Network Mode\s*:\s*OBSERVE")) {
        Write-Warning "AEGIS is currently SEALED. Planned uninstall requires 'aegis unseal-request' -> 48h (or 15m burn-in) -> 'aegis unseal-confirm', OR use aegis-rescue.exe with your emergency code."
        exit 1
    }
}

Write-Host "Uninstalling Project AEGIS..."
if (Test-Path $AegisExe) {
    & $AegisExe cleanup-unsealed
}
foreach ($svcName in @("AegisSentinel", "AegisCore")) {
    sc.exe sdset $svcName "D:(A;;GA;;;SY)(A;;GA;;;BA)" | Out-Null
    sc.exe failureflag $svcName 0 | Out-Null
    sc.exe config $svcName start= disabled | Out-Null
    sc.exe stop $svcName | Out-Null
}
sc.exe stop WinDivert | Out-Null

$deadline = (Get-Date).AddSeconds(8)
while ((Get-Date) -lt $deadline) {
    $alive = Get-Process AegisCore, AegisSentinel -ErrorAction SilentlyContinue
    if (-not $alive) { break }
    Start-Sleep -Milliseconds 300
}
Get-Process AegisCore, AegisSentinel -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

foreach ($svcName in @("AegisSentinel", "AegisCore", "WinDivert")) {
    sc.exe delete $svcName | Out-Null
}

Remove-Item "C:\Program Files\Aegis" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "C:\ProgramData\Aegis" -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Uninstall complete."
