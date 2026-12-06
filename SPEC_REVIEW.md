# Review of [SPEC.md](file:///d:/Blocker/SPEC.md)

**Verdict:** The direction is right: host-level SNI inspection that happens before the VPN encrypts anything, a time-locked unseal, and a blocklist compiled into the binary. But several of the spec's central claims are **technically false**, and two of the designs **open the bypasses they were meant to close**. If we build it as written, Impulse-You gets in within 15 minutes.

---

## 0. The honest ground rule (missing from the spec)

> [!IMPORTANT]
> On a machine where you are Administrator and have physical access, **no software can be unbreakable**. You can always boot from a USB stick, take ownership of files, load a signed-but-vulnerable driver, or reinstall Windows. What we can realistically promise is: **getting around it takes hours, needs a reboot into another OS, and feels like deliberate sabotage.** That's long enough for the urge to pass. The spec should say this outright. If it doesn't, we'll end up designing around guarantees we can't keep.

There's one real way to get close to "even I can't break it". The spec doesn't have it yet (see §3): **a firmware lock plus a signed WDAC policy, with the keys given away.**

---

## 1. Critical: claims that are false

| # | Spec claim | Reality | Fix |
|---|---|---|---|
| 1.1 | A DENY ACE for Administrators makes `taskkill /F` return "Access is denied" ([L142](file:///d:/Blocker/SPEC.md#L142)) | An elevated admin holds **`SeDebugPrivilege`**, which skips the process DACL check entirely. `SeTakeOwnershipPrivilege` gets around SCM and NTFS DACLs too. Process Hacker kills the service in one click. | Treat DACLs as a speed bump only. The real defense is **fail-closed networking** (1.4): killing the process should **cut** the internet, not unblock it. |
| 1.2 | Tier 1A `aegis_drv.sys` is a deliverable ([L126](file:///d:/Blocker/SPEC.md#L126)) | With Secure Boot ON, a custom driver needs **Microsoft attestation signing**: an EV certificate (usually needs a registered business, ~$300–600/yr) plus a Partner Center account. `ObRegisterCallbacks` also needs `/INTEGRITYCHECK`. Test-signing means **you hold the off switch** (`bcdedit /set testsigning off` and reboot). Your machine also has **no WDK or Windows SDK installed**. | Move Tier 1A to a **v2 / optional** track. v1 = WinDivert plus WFP. |
| 1.3 | "`taskkill` gives 0ms of open adult access" ([L193](file:///d:/Blocker/SPEC.md#L193)) | In Tier 1B, if the process holding the WinDivert handle dies, **WinDivert stops diverting and traffic flows freely (fail-open)**. Nothing in the spec actually enforces fail-closed. | Use the pattern in 1.4. |
| 1.4 | The fail-closed "Dead-Man's Gate" is described but has no mechanism | — | **Concrete design:** install **persistent WFP BLOCK** filters for outbound non-loopback TCP 80/443 and UDP 53/443. AEGIS opens a **`FWPM_SESSION_FLAG_DYNAMIC`** WFP session and adds higher-weight **PERMIT** filters. When the process dies or is killed, BFE automatically deletes the dynamic session's permits and the blocks take over. This is the same idea VPN kill switches use, and it works without a custom driver. |
| 1.5 | The 15-minute anti-brick timer runs "inside `aegis_drv.sys` / WFP recovery task" ([L193](file:///d:/Blocker/SPEC.md#L193)) | Tier 1B has no driver, and WFP has no timers. Also, "Safe-WFP mode" filters by **IP**, and through your VPN's FakeIP (`198.18.0.0/15`) IP blocks do nothing. **Net effect: kill both services, wait 15 minutes, browse freely.** | **Delete this timer.** See §4 for a replacement anti-brick design. |
| 1.6 | 5ms per-packet watchdog: when it times out or panics, the packet passes ([L194](file:///d:/Blocker/SPEC.md#L194)) | A **fail-open parser** invites crafted bypasses: malformed or oversized ClientHellos via `utls` / `curl-impersonate`. | Rule: **anything that looks like a TLS/QUIC/HTTP handshake but won't parse gets dropped.** Only traffic that isn't a handshake (VPN outer packets) passes. |
| 1.7 | "DPI inside VPN tunnels" (whole of §3) | It's only true when the encrypting component **sends traffic back through the host network stack**: a TUN adapter or a loopback proxy. These bypass it completely: **browser-built-in VPNs** (Opera, Edge Secure Network), **HTTPS-proxy extensions** (CONNECT inside TLS to a remote host), **Tor Browser**, **a VM/Windows Sandbox with a VPN inside it**, `ssh -D` to a remote box used without a local SOCKS port, and self-hosted DoH. | Add an **application-control layer** (§3) and state these limits in the spec. |

---

## 2. High: real gaps in the DPI design

1. **The TLS ClientHello spans multiple TCP segments.** Chrome's post-quantum (X25519MLKEM768) ClientHello is about 1.8 KB, which is bigger than one segment, and **Chrome randomizes extension order**, so the SNI can land in the second segment. DPI-evasion tools such as **GoodbyeDPI / zapret / ByeDPI** (which also run on WinDivert) deliberately split the handshake into 1-byte pieces, reorder them, and send **fake decoy ClientHellos with low TTL**.
   - **Fix:** reassemble the TCP stream per flow (hold outbound segments until the ClientHello is complete, up to 16 KB). Block the flow if *any* ClientHello in it matches. Drop flows whose handshake never finishes.
2. **QUIC Initial decryption is a trap.** Chrome's "chaos protection" splits and reorders CRYPTO frames across several Initial packets, so reliable SNI extraction means a QUIC reassembly engine.
   - **Fix:** **block all QUIC** (drop outbound UDP/443 and QUIC long headers on any port) and set the Chrome/Edge `QuicAllowed=false` policy. YouTube falls back to HTTP/2 over TCP with no visible difference. That removes `quic.go` and a whole class of bypasses.
3. **There's no ECH defense once DoH is in play.** Stripping DNS `TYPE 65` does nothing if the browser fetches ECH configs over DoH. Portable or unbranded browsers (Chromium builds, Firefox Portable, LibreWolf, Thorium) ignore your HKLM policies.
   - **Fix:** (a) block the SNI **`cloudflare-ech.com`**, Cloudflare's ECH outer public name, which covers almost all real-world ECH; (b) block a **DoH/DoT endpoint SNI and IP list** (`dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`, `dns.quad9.net`, `doh.opendns.com`, `dns.nextdns.io`, …); (c) app control for portable browsers.
4. **Plain HTTP (port 80) on direct and TUN paths.** The spec only parses `Host:` on loopback. Parse it everywhere.
5. **SNI/CONNECT is the main enforcement point, not DNS.** With SOCKS5 remote resolution and FakeIP, most of your DNS never touches the host. The spec should treat DNS as a secondary, fail-fast layer.
6. **Only divert what's needed.** Divert **outbound** handshake packets only (WinDivert filters can match `tcp.Payload[0] == 0x16`, DNS, and HTTP methods). Use a per-flow verdict table. **YouTube video downloads are inbound and never leave the kernel**, so 4K playback cost is zero. That also makes the 5ms watchdog and Go GC-latency worries go away.

---

## 3. High: missing layer, application control (the real "even I can't break it")

The strongest mechanism Windows actually offers, ranked by strength:

| Level | Mechanism | What it stops |
|---|---|---|
| L1 | WinDivert + dynamic-session fail-closed WFP + SCM recovery + browser policies | Casual killing; DoH, QUIC, ECH, and Incognito in managed browsers |
| L2 | **Signed WDAC (App Control) policy**, signed with **your own cert whose private key you destroy or give away** | Tor, portable browsers, unapproved VPN/proxy cores, **vulnerable-driver (BYOVD) tricks** (Microsoft's driver block rules), replacing AEGIS binaries. A signed policy **can't be removed by an admin** without a signed replacement. |
| L3 | **UEFI supervisor password held by someone else**, USB/PXE boot disabled, Secure Boot locked, WinRE disabled | Booting WinPE or Linux to delete files or edit offline hives, turning off Secure Boot to strip WDAC, reinstalling from USB |

> [!CAUTION]
> L2 and L3 are genuine "burn the boats" steps. If a signed WDAC policy is misconfigured, **Windows can fail to boot**, and with L3 in place you can't get into the firmware to recover. Both must run in **audit mode for a week or more** before enforcement. This is the right path for your requirement, but it's a big decision.

The L2 allowlist needs to include your actual proxy and VPN cores (`xray`, `sing-box`, `clash`/`mihomo`, `hiddify`, WireGuard, …) and your browsers, along with an `ExtensionInstallAllowlist` so HTTPS-proxy and VPN extensions can't be added.

---

## 4. Medium: the timer and failover design

1. **`QueryUnbiasedInterruptTime` stops during sleep and shutdown** ([L178](file:///d:/Blocker/SPEC.md#L178)). If you shut the PC down at night, "48 hours" turns into roughly 5 days of real time. The spec's "event log + optional NTP" fallback is vague, and you can tamper with both. **Decide one of these:**
   - (a) count **uptime only** (simple, can't be faked, but slow in practice), or
   - (b) count **wall time verified by an authenticated network time source**: the HTTPS `Date` header from 3 or more independent hosts, cross-checked against monotonic time while running.
2. **Any invalid or missing state means SEALED.** Deleting `state.seal` from WinPE must re-arm the lock, not clear it. The HMAC key is extractable by an admin (DPAPI machine key), so the design has to make **forging** pointless. The spec should say this explicitly.
3. **The 500-character anti-paste test is friction, not security.** An AutoHotkey script typing at about 60ms per key with random jitter beats the `<18ms` cadence check. That's fine because the **48-hour delay is the real defense**, but the spec shouldn't oversell the challenge. Suggestion: 5 × 100-character segments (a typo resets only the current segment) so it doesn't become sadistic.
4. **Replacement anti-brick design (instead of the 15-minute timer):**
   - SCM failure actions restart the service immediately; the sentinel is a second restarter. Drop the 50ms "Hydra" heartbeat; 1s is plenty.
   - Repeated internal crashes **stay fail-closed** and show a tray alert.
   - **Burn-in / probation period:** for the first 7–14 days the unseal delay is **15 minutes**, not 48 hours, so real bugs can't brick you. After that, the lock arms itself.
   - **Break-glass envelope (optional):** a one-time recovery code generated at install and given to a trusted person. Your call.

---

## 5. Medium: classification

1. **The allowlist runs before the blocklist** ([L207](file:///d:/Blocker/SPEC.md#L207)), and it includes `*.googleusercontent.com`, `*.google.com`, `*.githubusercontent.com` ([L89](file:///d:/Blocker/SPEC.md#L89)). Those host user content: Blogger, Sites, Drive, image search thumbnails. **Fix:** the allowlist should only **skip heuristics and ECH restrictions**. The explicit core and user blocklists always win.
2. **Google Images / Bing / YouTube are the obvious leaks.** Add `ForceGoogleSafeSearch`, Bing strict mode, and optionally `ForceYouTubeRestrict` (moderate restricted mode hides some legitimate videos, so it's your choice).
3. **Normalize to ASCII/Punycode A-labels**, not decoded Unicode (the spec says "Punycode decoded"). Decoding opens the door to look-alike-character tricks.
4. **Adult-adjacent platforms** (Reddit NSFW, X/Twitter, Telegram) are in practice the biggest leak after tube sites. The spec is silent on them. That's a decision (see below).

---

## 6. Low: corrections and cleanup

- "WHQL-signed WinDivert": it's Microsoft-signed (attestation), not WHQL-certified. Defender and some AVs **flag WinDivert as a hacktool**, and self-protecting services plus DACL tricks look like malware. Plan for Defender exclusions.
- The `ALTITUDE "327510"` for Ob callbacks is minifilter terminology. Ob altitudes are arbitrary strings.
- The phone isn't covered. The "ease of access" argument applies there too (a DNS filter plus Screen Time or Digital Wellbeing with someone else's PIN).
- Toolchain on this machine: **Go 1.26 ✅**, VS 2022 ✅, **no WDK/SDK ❌**, **Rust has no default toolchain ❌**. That's another reason v1 should be Go + WinDivert.

---

## 7. Proposed v1 scope (cut / add)

| Cut from v1 | Add to v1 |
|---|---|
| Tier 1A custom kernel driver (→ v2) | Dynamic-session fail-closed WFP (1.4) |
| QUIC Initial decryption | Block all QUIC + `QuicAllowed=false` |
| 15-minute catastrophic timer | TCP stream reassembly + decoy-resistant flow verdicts |
| 5ms fail-open watchdog | `cloudflare-ech.com` + DoH endpoint blocks |
| 50ms Hydra heartbeat | Port-80 `Host:` parsing on every path |
| Selective TYPE 65 stripping (keep a simple strip-all, minus the allowlist) | Burn-in period + "invalid state = SEALED" |
| | Signed WDAC (audit first) and the UEFI-lock install guide, as a separate opt-in hardening phase |

---

## Decisions needed from you

1. **Hardening ceiling:** stop at L1 (software only), go to L2 (signed WDAC), or L3 (WDAC + UEFI password given to someone else)?
2. **Timer clock:** uptime-only, or network-verified wall time?
3. **Break-glass:** a recovery code with a trusted person, or none?
4. **Adult-adjacent platforms:** block Reddit NSFW / X / etc., or leave them alone?
5. **YouTube Restricted Mode:** on (moderate) or off?
