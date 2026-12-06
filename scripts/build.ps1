$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "[1/4] Running unit tests..."
go test -v ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$OutDir = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "[2/4] Building aegis.exe and aegis-rescue.exe..."
go build -ldflags="-s -w" -o (Join-Path $OutDir "aegis.exe") .\cmd\aegis
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go build -ldflags="-s -w" -o (Join-Path $OutDir "aegis-rescue.exe") .\cmd\aegis-rescue
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$WdDir = Join-Path $Root "third_party\windivert"
$HasWinDivert = (Test-Path (Join-Path $WdDir "WinDivert.dll")) -and (Test-Path (Join-Path $WdDir "WinDivert64.sys"))

if ($HasWinDivert) {
    $WdAsset = Join-Path $Root "internal\assets\wd"
    $CoreAsset = Join-Path $Root "internal\assets\core"
    New-Item -ItemType Directory -Force -Path $WdAsset | Out-Null
    New-Item -ItemType Directory -Force -Path $CoreAsset | Out-Null

    try {
        Copy-Item (Join-Path $WdDir "WinDivert.dll") (Join-Path $WdAsset "WinDivert.dll") -Force
        Copy-Item (Join-Path $WdDir "WinDivert64.sys") (Join-Path $WdAsset "WinDivert64.sys") -Force

        Write-Host "[3/4] Pass 1: Building final AegisCore.exe with embedded WinDivert..."
        $coreOut = Join-Path $OutDir "AegisCore.exe"
        go build -tags embed_windivert -ldflags="-s -w" -o $coreOut .\cmd\aegis-core
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "[4/4] Pass 2: Building AegisSentinel.exe embedding exact AegisCore.exe + WinDivert..."
        Copy-Item $coreOut (Join-Path $CoreAsset "AegisCore.exe") -Force
        go build -tags "embed_windivert,embed_core" -ldflags="-s -w" -o (Join-Path $OutDir "AegisSentinel.exe") .\cmd\aegis-sentinel
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Copy-Item (Join-Path $WdDir "WinDivert.dll") (Join-Path $OutDir "WinDivert.dll") -Force
        Copy-Item (Join-Path $WdDir "WinDivert64.sys") (Join-Path $OutDir "WinDivert64.sys") -Force
    } finally {
        Remove-Item $WdAsset, $CoreAsset -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    Write-Warning "WinDivert.dll / WinDivert64.sys not found in $WdDir. Building without embedded WinDivert."
    go build -ldflags="-s -w" -o (Join-Path $OutDir "AegisCore.exe") .\cmd\aegis-core
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build -ldflags="-s -w" -o (Join-Path $OutDir "AegisSentinel.exe") .\cmd\aegis-sentinel
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "Build complete -> $OutDir"
Get-ChildItem $OutDir
