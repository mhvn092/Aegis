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
