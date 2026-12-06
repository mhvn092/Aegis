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
foreach ($svcName in @("AegisSentinel", "AegisCore", "WinDivert")) {
    sc.exe stop $svcName | Out-Null
    sc.exe delete $svcName | Out-Null
}

# Run cleanup via aegis-rescue if available or remove directories
Remove-Item "C:\Program Files\Aegis" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "C:\ProgramData\Aegis" -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Uninstall complete."
