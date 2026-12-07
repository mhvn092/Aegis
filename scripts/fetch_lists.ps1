$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$OutGz = Join-Path $Root "internal\lists\nsfw_domains.txt.gz"

$Protected = @(
    "youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com",
    "ytimg.com", "ggpht.com", "youtubei.googleapis.com", "google.com",
    "googleapis.com", "gstatic.com", "github.com", "githubusercontent.com",
    "microsoft.com", "windowsupdate.com", "msftconnecttest.com", "cloudflare.com"
)
$Mixed = @("reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "reddituploads.com", "redditblog.com", "4chan.org", "4channel.org", "4cdn.org", "4chan.com")

function Test-ExcludedSuffix($domain, $suffixes) {
    foreach ($s in $suffixes) {
        if ($domain -eq $s -or $domain.EndsWith("." + $s)) { return $true }
    }
    return $false
}

$set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

Write-Host "Downloading OISD NSFW..."
$oisd = (Invoke-WebRequest -Uri "https://nsfw.oisd.nl/domainswild2" -UseBasicParsing -TimeoutSec 30).Content
foreach ($raw in ($oisd -split "`n")) {
    $d = $raw.Trim().TrimStart("*.").ToLowerInvariant()
    if ([string]::IsNullOrEmpty($d) -or $d.StartsWith("#") -or $d -notmatch '^[a-z0-9.-]+\.[a-z]{2,}$') { continue }
    if ((Test-ExcludedSuffix $d $Protected) -or (Test-ExcludedSuffix $d $Mixed)) { continue }
    [void]$set.Add($d)
}

Write-Host "Downloading StevenBlack porn-only..."
$sb = (Invoke-WebRequest -Uri "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts" -UseBasicParsing -TimeoutSec 30).Content
foreach ($raw in ($sb -split "`n")) {
    $line = $raw.Trim()
    if ([string]::IsNullOrEmpty($line) -or $line.StartsWith("#")) { continue }
    $parts = $line -split '\s+'
    if ($parts.Count -lt 2) { continue }
    $d = $parts[1].ToLowerInvariant()
    if ($d -eq "localhost" -or $d -notmatch '^[a-z0-9.-]+\.[a-z]{2,}$') { continue }
    if ((Test-ExcludedSuffix $d $Protected) -or (Test-ExcludedSuffix $d $Mixed)) { continue }
    [void]$set.Add($d)
}

$list = [System.Collections.Generic.List[string]]::new($set)
$list.Sort([System.StringComparer]::Ordinal)
Write-Host "Unique NSFW domains collected: $($list.Count)"

$fs = [System.IO.File]::Create($OutGz)
$gz = [System.IO.Compression.GZipStream]::new($fs, [System.IO.Compression.CompressionLevel]::Optimal)
$sw = [System.IO.StreamWriter]::new($gz, [System.Text.Encoding]::ASCII)
foreach ($d in $list) {
    $sw.WriteLine($d)
}
$sw.Dispose()
$gz.Dispose()
$fs.Dispose()

$fi = Get-Item $OutGz
Write-Host "Wrote $($fi.FullName) ($($fi.Length) bytes)"
