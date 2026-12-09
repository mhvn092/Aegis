# Project AEGIS

Self-adversarial, software-only adult content and platform blocker for Windows 11 x64 (`Go 1.26`, no cgo) using **WinDivert 2.2** and **Windows Filtering Platform (WFP)**.

See [SPEC.md](SPEC.md) for the full technical architecture and [RECOVERY.md](RECOVERY.md) for emergency/manual recovery paths.

## Highlights
- **VPN & Proxy Aware:** Inspects loopback HTTP `CONNECT` / `SOCKS5` proxies (`127.0.0.1:10809`, `10808`, etc.) and virtual TUN/Wintun adapters prior to encryption, with per-stage proxy flight release and TCP segment reassembly (handles Chrome PQ handshakes, GoodbyeDPI/zapret fragmentation, and low-TTL decoys).
- **YouTube Untouched:** Protected allowlist fast-path (`youtube.com`, `googlevideo.com`, `ytimg.com`, `youtu.be`), `ForceYouTubeRestrict=0`, inbound video streams never leave the kernel.
- **Fail-Closed WFP Gate:** `AegisCore` holds a dynamic `FWPM_SESSION_FLAG_DYNAMIC` WFP permit; killing `AegisCore` closes the persistent `AEGIS-GATE` block until `AegisSentinel` / SCM restarts it.
- **Automated Bug Failover:** Crash records + differential health probes (`49990–49999` locked to `AegisSentinel.exe`) detect engine faults and transition through escalating holds (`3 / 10 / 30 min`) into `LIMP` mode with `5 min` canary recovery.
- **Odysseus Lock & Emergency Code:** 7-day burn-in (`15m` unseal) -> `48h` monotonic + network-time-verified cooldown, server-verified anti-paste challenges, instant `aegis lock` panic cancel, and an offline/Safe-Mode Argon2id `aegis-rescue.exe` emergency code tool.

## Build
1. Place WinDivert 2.2.2 x64 (`WinDivert.dll`, `WinDivert64.sys`) in `third_party/windivert/` (add a Defender path exclusion for `third_party\windivert` if needed).
2. Run tests and two-pass embedded build:
   ```powershell
   pwsh -ExecutionPolicy Bypass -File scripts\build.ps1
   ```

## Install, Update & Rollout
```powershell
# Run as Administrator (starts in OBSERVE mode — logs verdicts without blocking)
pwsh -ExecutionPolicy Bypass -File scripts\install.ps1

# Verify VPN/proxy + YouTube and inspect captured traffic
aegis vpn-check
aegis log

# Update binaries in-place while in OBSERVE or UNSEALED mode
pwsh -ExecutionPolicy Bypass -File scripts\update.ps1

# Arm blocking (starts 7-day burn-in)
aegis enforce
```

## Mixed Platforms (Reddit & 4chan)
Reddit and 4chan DNS is steered to a local HTTPS path filter on `127.0.0.1:443` (`127.0.22.44`, scoped local CA). It blocks NSFW subreddits (over18 responses) and NSFW 4chan boards (e.g. `/gif/`) while allowing SFW paths and media. Direct/proxy bypasses of the filter are blocked (`BLOCK_MIXED_BYPASS`).

## VPN / TUN Coexistence (e.g. Happ, xray)
- AEGIS auto-detects the active TUN default-route adapter and scopes WinDivert to loopback + that adapter, with a matching WFP guard for the shadowed physical NIC, so the VPN's outer tunnel is never re-injected.
- Trusted tunnel cores are auto-enrolled at install (`aegis-rescue.exe --init-install`); their loopback forwarding is exempt while browser/app traffic into the proxy is still inspected.
- Note: the VPN itself typically adds ~2–3 s per new HTTPS connection; this is independent of AEGIS (verify with `aegis pause`/maintenance benchmarks).

## Emergency Code (single-use)
`aegis-rescue.exe --init-install` generates the code (type it back to confirm). Using it to pause (`--action pause`, 2 h MAINTENANCE) **consumes** it; run `--init-install` again to generate a new one. Updating while sealed requires a pause first:
```powershell
& "C:\Program Files\Aegis\bin\aegis-rescue.exe" --action pause
pwsh -ExecutionPolicy Bypass -File scripts\update.ps1
& "C:\Program Files\Aegis\bin\aegis-rescue.exe" --init-install   # new code
aegis lock
```

## Diagnostics
`aegis status`, `aegis log [--blocked]`, `aegis vpn-check`. Malformed/timeout blocks include state, ports and stream prefix in the reason for troubleshooting.
