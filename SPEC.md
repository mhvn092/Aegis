# Project AEGIS — Technical Specification v2

**Platform:** Windows 11 x64 (10.0.26200+) · **Language:** Go 1.26 (no cgo) · **Packet engine:** WinDivert 2.2 (Microsoft-signed driver) + Windows Filtering Platform (WFP)
**Workspace:** `d:\Blocker` · **Status:** Approved design, pre-implementation
**Supersedes:** v1 (see `SPEC_REVIEW.md` for why v1 was rejected)

---

## 1. Purpose & Honest Security Model

AEGIS blocks adult websites and adult-adjacent platforms on this PC. It's built to hold up against its own owner (a technically skilled Administrator) acting on impulse, and it must never interfere with VPNs, local proxies, or YouTube.

> [!IMPORTANT]
> **AEGIS is software-only.** No BIOS/UEFI lock, no signed WDAC policy, no custom kernel driver. On a machine where you are Administrator, software-only protection is **friction, not a mathematical guarantee**. The design goal is:
> 1. **No quick bypass.** Killing processes, stopping services, editing files, editing the registry, switching VPN, changing proxy, using DoH, or changing the clock either does nothing or **cuts the internet entirely** (fail-closed).
> 2. **Every remaining bypass takes deliberate, multi-step sabotage** (≈1 hour or more of focused effort, custom code, or booting another OS). That's longer than an urge lasts.
> 3. **A bug can never force a Windows reinstall.** There are automatic failover, an emergency code, and a documented manual recovery path.

### 1.1 Hard requirements

| ID | Requirement |
|---|---|
| **R1** | **YouTube is never blocked, restricted, or degraded.** No Restricted Mode, no SafeSearch on YouTube. |
| **R2** | **Full VPN and proxy compatibility**: TUN-mode VPNs (WireGuard, OpenVPN, sing-box/Clash/Hiddify TUN), local proxy cores (xray, v2ray, sing-box, mihomo/Clash, Hiddify, NekoRay/NekoBox, Psiphon, Lantern), QUIC-based tunnels (Hysteria2, TUIC), FakeIP, split routing, and DPI-evasion tools that fragment the TLS handshake. |
| **R3** | Not a killable process. Killing or stopping components must **fail closed**, never open. |
| **R4** | **Bug failover:** if AEGIS itself breaks the internet, it detects this and recovers **automatically**, without the user changing or reinstalling Windows. |
| **R5** | **Emergency code** held by a trusted person gives an instant, offline way out. |
| **R6** | Blocks adult sites **and adult-adjacent platforms** (X/Twitter, Reddit, 4chan including /gif/, imageboards and archives, Tumblr, …). |
| **R7** | Planned unseal/uninstall needs a challenge plus a **48-hour cooldown**, cancellable instantly. |

### 1.2 Non-goals (v1)
- BIOS/UEFI passwords, Secure Boot changes, signed WDAC, custom `.sys` drivers.
- TLS interception (MITM) on general web traffic. AEGIS never decrypts YouTube, GitHub, Google, banking, or general HTTPS; a **strictly scoped local Root CA (`127.0.22.44:443`)** mints leaf certificates *exclusively* for Reddit & 4chan so NSFW subforums can be blocked without blocking SFW boards/subreddits (see §5.3).
- Phones and other devices.
- VMs that run their own VPN *inside* the guest (accepted residual risk, §7.4).

---

## 2. Architecture

```mermaid
flowchart TD
    subgraph User["User session"]
        CLI["aegis.exe (CLI)<br/>status, block, unseal, appeal"]
        Rescue["aegis-rescue.exe<br/>standalone, offline, emergency code"]
    end

    subgraph Services["SYSTEM services"]
        Core["AegisCore<br/>WinDivert DPI, flow table, classifier,<br/>DNS injector, owns the dynamic WFP permit"]
        Sentinel["AegisSentinel<br/>state machine and timers, WFP gate owner,<br/>health probes, failover, integrity repair,<br/>browser policies and hosts enforcement"]
        Core <-->|"named pipe, 1s heartbeat"| Sentinel
    end

    subgraph Kernel["Kernel (Microsoft components + signed WinDivert)"]
        WFP["WFP / BFE<br/>persistent BLOCK gate + dynamic PERMIT"]
        WD["WinDivert64.sys<br/>NETWORK layer (packets) + FLOW layer (process attribution)"]
    end

    CLI --> Sentinel
    Core <--> WD
    Core --> WFP
    Sentinel --> WFP
    Rescue -.->|"code verified: remove filters, services"| WFP
```

| Component | Runs as | Responsibility |
|---|---|---|
| `AegisCore` | Service, LocalSystem | Packet interception and inspection, TCP reassembly, classification, verdicts, DNS answer injection, holds the **dynamic WFP permit session** (§6.1). |
| `AegisSentinel` | Service, LocalSystem | Owns persistent state and all timers, the WFP gate filters, health and differential probes, failover state machine, integrity checks and self-repair of Core and WinDivert, browser policy and hosts-file enforcement. Deliberately small: no packet parsing. |
| `aegis.exe` | User (elevation not required for most commands) | CLI over named pipe `\\.\pipe\aegis-ctl`. |
| `aegis-rescue.exe` | Elevated, standalone | Emergency-code recovery. Works **with no AEGIS service running, offline, and in Safe Mode.** |
| `WinDivert64.sys` / `WinDivert.dll` | Kernel / loaded by Core | Embedded in the Core and Sentinel binaries, extracted to `C:\Program Files\Aegis\bin`. Loaded from Go through `syscall.LoadDLL` (no cgo). |

Install root: `C:\Program Files\Aegis\` (binaries) and `C:\ProgramData\Aegis\` (state, logs).

---

## 3. Traffic Interception (VPN- and Proxy-Aware)

### 3.1 Where plaintext is visible

AEGIS inspects traffic **wherever the host network stack still carries it in plaintext**:

| Path | Example | What AEGIS sees |
|---|---|---|
| **A. Direct** | Browser to Internet, no VPN | DNS, TLS ClientHello SNI, HTTP `Host` |
| **B. TUN / virtual adapter** | WireGuard, OpenVPN TAP, sing-box/Clash/Hiddify TUN, Wintun | Browser packets **entering the TUN adapter before the VPN encrypts them**: DNS, SNI, `Host` |
| **C. Loopback proxy** | Browser to `127.0.0.1:10808` to xray, v2rayN, Psiphon, Lantern, Tor Browser's `tor.exe` | HTTP `CONNECT host:port`, SOCKS5 domain requests, then the inner TLS ClientHello SNI on the same loopback flow |
| **D. Remote plaintext HTTP proxy** | Browser to `proxy.example:8080` using plain `CONNECT` | `CONNECT host:port` on the wire |

> [!NOTE]
> Most circumvention tools (Psiphon, Lantern, Tor Browser, v2rayN, Hiddify, NekoRay) expose a **loopback SOCKS/HTTP proxy or a TUN adapter**, so they fall under paths B and C and stay **fully usable**. Only the blocked destinations are refused. `.onion` is refused at the SOCKS layer.

### 3.2 WinDivert handles

| Handle | Layer | Mode | Filter (summary) |
|---|---|---|---|
| `H_NET` | `NETWORK` | Divert, **priority −30000** (lowest, so it sees the **final** bytes after any other WinDivert tool such as GoodbyeDPI or zapret) | `outbound and ((tcp and tcp.PayloadLength > 0) or udp.DstPort == 53 or tcp.DstPort == 53 or (udp and udp.Payload[0] >= 0xC0))` excluding AEGIS probe ports (§8.3). **Covers loopback and every interface.** |
| `H_FLOW` | `FLOW` | Sniff, recv-only | All flow established/deleted events, giving the 5-tuple and **ProcessId**, used for process attribution. |

- **Inbound traffic is never diverted.** YouTube video downloads are inbound, so they never leave the kernel. **Zero effect on 4K playback.**
- Outbound packets of flows with a final verdict are hit in an O(1) flow-table lookup and re-injected immediately (batched `WinDivertRecvEx`/`SendEx`, up to 64 packets per call).

### 3.3 TCP flow inspection (handles fragmentation and DPI-evasion tools)

Per outbound TCP flow (keyed by 5-tuple), Core keeps a state machine:

```text
NEW ─► first payload bytes classify the flow:
   ├─ TLS record header (0x16 0x03 0x0[0-4])  ─► TLS_HANDSHAKE
   ├─ "CONNECT " / HTTP method token           ─► HTTP
   ├─ SOCKS5 greeting 0x05 (loopback only)     ─► SOCKS5
   └─ anything else                            ─► OPAQUE (verdict: ALLOW, stop inspecting)
```

- **Reassembly.** Segments are buffered by sequence number until a complete ClientHello, HTTP request line plus headers, or SOCKS5 stage is assembled. This handles Chrome's ~1.8 KB post-quantum ClientHello split across segments, randomized extension order, and **deliberate 1-byte fragmentation** by xray `fragment`, GoodbyeDPI, zapret, and ByeDPI. Buffer caps: 16 KB, 3 s per active flight.
- **Per-stage proxy release (no multi-flight deadlock).** Multi-round-trip proxy handshakes (`SOCKS5` greeting, `SOCKS5` auth, approved `SOCKS5 CONNECT`, approved `HTTP CONNECT`) immediately release their held packets once validated while keeping the flow in inspection state for the browser's next flight (e.g., the inner TLS ClientHello).
- **Decoys & low-TTL fakes.** Low-TTL (`TTL <= 8`) decoy packets (used by GoodbyeDPI/zapret) are scanned for blocked domains and immediately passed without poisoning the authoritative reassembly stream. Every overlapping or conflicting candidate handshake in a flow is also classified; **the flow is blocked if any candidate matches the blocklist**, otherwise it's allowed.
- **SOCKS5 to TLS chaining.** After a SOCKS5 `CONNECT`, the domain (ATYP `0x03`) is classified. If the request used an IP (ATYP `0x01`/`0x04`, e.g. FakeIP), the flow moves to `TLS_HANDSHAKE` and the inner SNI is classified. HTTP `CONNECT` chains the same way.
- **Fail-closed parsing.** A flow that **looks like** TLS, HTTP, or SOCKS5 (outside low-TTL decoys) but can't be parsed, overflows the buffer, or times out is **dropped**. Only flows that don't look like a handshake (`OPAQUE`: VPN outer traffic, Shadowsocks, VMess, SSH, …) pass without classification.
- **Block action.** Drop the held segments and inject a TCP RST toward the local socket. The browser fails instantly with a connection-reset error.

### 3.4 QUIC / HTTP/3

AEGIS does **not** decrypt QUIC. Instead:
- **Untrusted processes** (browsers, everything else): outbound UDP/443 and any outbound UDP packet with a QUIC long header is **dropped**. Browsers fall back to TCP within milliseconds, and YouTube runs over HTTP/2 with no visible difference.
- **Trusted Tunnel Apps** (§3.6) are exempt, so **Hysteria2, TUIC, WireGuard-over-443 and other QUIC/UDP tunnels keep working.**
- Implementation: WFP `ALE_AUTH_CONNECT` block for UDP/443 plus higher-weight per-app permits for the trusted apps, and a WinDivert long-header drop for non-443 ports attributed through `H_FLOW`.
- Browser policy `QuicAllowed=false` / `network.http.http3.enable=false` (§6.5) as defense in depth.

### 3.5 DNS (in place, FakeIP-safe)

DNS is a **secondary, fail-fast layer**. SNI, `CONNECT`, and SOCKS are the primary enforcement points, because SOCKS remote resolution and FakeIP mean much DNS never touches the host.
- Outbound UDP/TCP port-53 queries on **any interface, including loopback and TUN**, are parsed in place.
- **Allowed name:** the packet is re-injected **unmodified to its original destination** (the VPN's FakeIP resolver `198.18.0.2`, `172.19.0.2`, `127.0.0.1`, ISP DNS, …). Routing and split-DNS are untouched.
- **Blocked name:** the query is dropped and an `NXDOMAIN` reply is injected back to the caller.
- **`HTTPS` (type 65) / `SVCB` (type 64)** for **non-protected** names: an empty `NOERROR` reply is injected, which prevents ECH config discovery through system DNS. Protected names (YouTube, Google) get a normal answer.
- AEGIS **never blocks DoH/DoT globally** (proxy cores depend on it). ECH is handled at the TLS layer (§3.7).

### 3.6 Trusted Tunnel Apps

A list of VPN/proxy executables that are exempt from the QUIC/UDP rule. **Their TCP/TLS traffic is still inspected like any other.**
- Each entry is bound to a **path plus a SHA-256 hash** (or the Authenticode signer, if signed).
- Default candidates (enrolled at install only if present): `xray.exe`, `v2ray.exe`, `sing-box.exe`, `mihomo*.exe`, `clash*.exe`, `hysteria*.exe`, `tuic*.exe`, `hiddify*.exe`, `nekobox_core.exe`, `nekoray_core.exe`, `psiphon*.exe`, `openvpn.exe`, `wireguard.exe`, and the `System` process (WireGuardNT sends from the kernel).
- `aegis tunnel add <exe>` / re-enrolling after an unsigned core updates: **150-character challenge plus a 30-minute delay**. This stops a renamed browser from being enrolled on impulse to get uninspected QUIC.
- `aegis tunnel list` shows enrollment and hash status. A hash mismatch means that app falls back to untrusted (QUIC blocked) until re-enrolled. TCP traffic is unaffected.

### 3.7 ECH, in-browser VPNs, odd paths

| Vector | Handling |
|---|---|
| **Encrypted Client Hello** | ClientHellos whose outer SNI is a known ECH public name (**`cloudflare-ech.com`**, plus a maintained list) are blocked. Combined with the type-65 stripping and the browser policies, ECH can't hide a destination. A side effect is that unmanaged browsers using their own DoH may fail on ECH-enabled Cloudflare sites. |
| **Opera built-in VPN** | SNI `*.sec-tunnel.com` blocked; Opera policy disables the VPN. |
| **Browser VPN extensions** | `ExtensionInstallBlocklist` of known VPN/proxy-to-remote extension IDs (maintained list). Local-proxy switchers such as SwitchyOmega stay allowed. |
| **Remote HTTPS proxy configured in the browser** | Residual risk (CONNECT is inside TLS). Optional hardening flag `--lock-browser-proxy` sets the browser `ProxyMode=system`, and Sentinel then only allows system proxies that are empty, loopback, or plaintext HTTP. **Off by default**, to protect your proxy workflow. |
| **Plain HTTP** | `Host` header classified on every path. |
| **IPv6** | Every rule applies to v4 and v6. |

---

## 4. Classification Engine

### 4.1 Normalization
Lowercase, strip the trailing dot, **convert to ASCII A-labels (Punycode `xn--`)**, reject names that are invalid or longer than 253 characters (fail closed for TLS/HTTP), and strip `:port`.

### 4.2 Decision order

| Order | Stage | Effect |
|---|---|---|
| 1 | **Core blocklist** (compiled into the binary) and **adjacent-platform list** (§5) | `BLOCK_CORE` / `BLOCK_PLATFORM` |
| 2 | **User blocklist** (`aegis block`, append-only) | `BLOCK_USER` |
| 3 | **Adult TLDs**: `.xxx` `.porn` `.sex` `.adult` `.sexy` `.cam` `.webcam` | `BLOCK_TLD` |
| 4 | **Protected allowlist** (§4.3) | `ALLOW_PROTECTED`, which **skips** stages 5 and 6 and keeps type-65 answers |
| 5 | **Day-zero heuristics** (§4.4) | `BLOCK_HEURISTIC` (appealable, §4.5) |
| 6 | **Synced list** (`rules.aegis`, OISD-NSFW / StevenBlack-porn) | `BLOCK_SYNC` |
| — | Otherwise | `ALLOW` |

Explicit lists **always win over** the allowlist. The allowlist only protects against heuristic or synced-list **false positives**.

### 4.3 Protected allowlist (suffix match on label boundaries)
`youtube.com`, `youtu.be`, `youtube-nocookie.com`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtubei.googleapis.com`, `google.com`, `googleapis.com`, `gstatic.com`, `github.com`, `githubusercontent.com`, `microsoft.com`, `windowsupdate.com`, `msftconnecttest.com`, `cloudflare.com`.
- `youtube.com.evil.xxx` does **not** match: suffix matching runs on the rightmost labels only.
- These names **can't be added to the user blocklist**. That keeps YouTube from ever being blocked, and it stops the health probes from being sabotaged (§8.3).

### 4.4 Heuristics
- High-confidence brand roots matched as label substrings: `pornhub`, `xvideos`, `xnxx`, `xhamster`, `redtube`, `youporn`, `spankbang`, `eporner`, `chaturbate`, `stripchat`, `bongacams`, `livejasmin`, `camsoda`, `onlyfans`, `fansly`, `brazzers`, `nhentai`, `hanime`, `rule34`, `e621`, `gelbooru`, `danbooru`, `motherless`, `redgifs`, `hentai`, `porn`, `xxx`, `nsfw`, …, catching mirrors like `xvideos99.xyz`.
- Weak tokens (`sex`, `cam`, `nude`, `milf`, `fap`, `lewd`, …) only score in combination, with an exclusion list (`essex`, `sussex`, `middlesex`, `scunthorpe`, `analytics`, `cockpit`, `camera`, `cambridge`, `campus`, `document`, …).

### 4.5 Heuristic appeal (false-positive path)
`aegis appeal <domain>` is accepted **only if the verdict was `BLOCK_HEURISTIC` or `BLOCK_SYNC`**. It needs a 150-character challenge and a **24-hour delay**, then adds a domain-specific exception. Core, platform, TLD, and user blocks are **never appealable**.

### 4.6 Storage
- Core and platform lists, TLDs, heuristics, and the allowlist are **compiled into the binary** (Go `embed` / generated tables). There's no file to edit.
- `C:\ProgramData\Aegis\rules.aegis` holds the user blocks, appeals, and synced lists. It is append-only, AES-256-GCM encrypted and HMAC-SHA256 authenticated. **If it's corrupted or missing, AEGIS rebuilds it from the compiled core** and replays the user blocks from the Sentinel's mirror in the registry. It never fails open.
- Matching uses a reversed-label suffix trie, O(labels).

---

## 5. Blocklist Categories

### 5.1 Core adult (compiled in)
497,500+ domains compressed (`nsfw_domains.txt.gz` from OISD NSFW + StevenBlack porn-only) plus explicit ThePornDude directories, tubes & CDNs (`phncdn.com`, `xvideos-cdn.com`, `xhcdn.com`, `rdtcdn.com`, `sxyprn.*`, `tblop.com`, …), JAV platforms, cams, creator platforms (OnlyFans, Fansly, ManyVids, …), NSFW AI & undress generators (`civitai.red`, `civitai.com`, `candy.ai`, `janitorai.com`, `chub.ai`, `nudify.*`, `undress.*`, …), hentai and booru sites, leak and aggregator sites (`coomer.*`, `kemono.*`, `thothub.*`, `fapello.*`, `erome.com`, `scrolller.com`, `imagefap.com`, `motherless.com`, `redgifs.com`), escort and hookup directories.

### 5.2 Adjacent platforms & mixed-platform path filtering (compiled in)

| Platform | Scope | Handling |
|---|---|---|
| **X / Twitter** | Whole platform | `x.com`, `twitter.com`, `t.co`, `twimg.com`, `twitpic.com`; frontends `nitter.*`, `xcancel.com`, `twstalker.com`, `sotwe.com` |
| **Reddit (NSFW subforums only)** | Targeted HTTPS path filter (`127.0.22.44`) | SFW subreddits (`/r/programming`, `/r/earthporn`, …) allowed; `/over18`, NSFW subreddit list + keywords, `over18=1` cookies, and `over18:true` responses blocked. Unfiltered mirrors (`redlib.*`, `libreddit.*`, `teddit.*`, `safereddit.com`, `reveddit.com`, `scrolller.com`) remain blocked whole-domain. |
| **4chan (NSFW boards only)** | Targeted HTTPS path filter (`127.0.22.44`) | SFW boards (`/g/`, `/fit/`, `/v/`, `/sci/`, …) allowed; NSFW boards (`/b/`, `/gif/`, `/s/`, `/hc/`, `/hm/`, `/h/`, `/e/`, `/u/`, `/d/`, `/y/`, `/t/`, `/hr/`, `/r/`, `/aco/`, `/soc/`, `/trash/`, `/bant/`) blocked on `4chan.org`, `4channel.org`, and `4cdn.org`. |
| **4chan archives** | Whole platform | `4plebs.org`, `archived.moe`, `desuarchive.org`, `thebarchive.com`, `archiveofsins.com`, `b4k.co`, `b4k.dev`, `warosu.org`, `fireden.net` |
| **Other imageboards** | Whole platform | `8kun.top`, `8chan.moe`, `7chan.org`, `2chan.net`, `endchan.net`, `kohlchan.net`, `lainchan.org` |
| **Tumblr & Pixiv** | Whole platform | `tumblr.com` (`*.media.tumblr.com`), `pixiv.net`, `pximg.net` |

### 5.3 Targeted Mixed-Platform Path Filter (`127.0.22.44`)
To allow SFW Reddit & 4chan without allowing `/gif/`, `/b/`, or NSFW subreddits, `AegisCore` runs a targeted local HTTPS reverse proxy on `127.0.22.44:443` backed by a local ECDSA Root CA (`CN=AEGIS Mixed-Platform Path Filter CA`). `CA.GetCertificate` strictly refuses every hostname outside `MixedPlatformSuffixes` (`reddit.com`, `4chan.org`, `4channel.org`, `4cdn.org`)—YouTube, GitHub, Google, and all other sites are never intercepted. DNS/hosts/`ProxyOverride` route mixed platforms to `127.0.22.44`, and WinDivert blocks (`BLOCK_MIXED_BYPASS`) any direct or loopback-proxy attempt by non-`AegisCore` processes to reach Reddit/4chan outside `127.0.22.44`. Other platforms without a path filter (X, Tumblr, Pixiv, 4chan archives) remain blocked whole-domain.

### 5.4 Not blocked by default (addable with `aegis block`)
Bluesky, Telegram Web, Discord, Instagram, DeviantArt, Imgur.

### 5.5 Search engines (YouTube untouched)
- Browser policy `ForceGoogleSafeSearch=true`, Edge/Bing strict SafeSearch, and **`ForceYouTubeRestrict=0` (explicitly off)**.
- AEGIS does **not** rewrite `www.google.*` DNS replies to fixed IPs, preserving VPN FakeIP routing and Google health probes; SafeSearch enforcement travels inside the encrypted browser session via enterprise policy. YouTube domains are **never rewritten or restricted**.

---

## 6. Anti-Tamper (Software-Only)

### 6.1 Fail-closed network gate (the core mechanism)

```mermaid
flowchart LR
    subgraph Sublayer["WFP sublayer 'AEGIS-GATE' (high weight, ALE_AUTH_CONNECT v4/v6)"]
        B["PERSISTENT BLOCK, weight 1<br/>all outbound, non-loopback, v4 and v6"]
        E["PERSISTENT PERMIT, weight 10<br/>loopback & DHCP / ND"]
        P["DYNAMIC PERMIT-ALL, weight 15<br/>owned by Core's FWPM_SESSION_FLAG_DYNAMIC session<br/>(or Sentinel's session in LIMP mode)"]
        Q["PERSISTENT BLOCK, weight 20/22<br/>QUIC UDP/443 (w20) & probe ports 49990-49999 for all apps (w22)"]
        SP["PERSISTENT PERMIT, weight 25<br/>AegisSentinel App ID on local ports 49990-49999"]
    end
```

- When Core runs, its dynamic permit lets traffic flow, and WinDivert then inspects it.
- **If Core is killed, crashes, or is suspended until its session drops, BFE deletes the dynamic permit automatically and the persistent BLOCK takes over: no internet at all, so no bypass.** Killing Core *cuts* the internet. It never opens it.
- This also covers VPN cores on arbitrary ports (WireGuard UDP/51820, Shadowsocks/8388): **everything** non-loopback is gated.
- At boot, the persistent BLOCK is active from the moment BFE starts until Core is up (a few seconds).
- **Safe Mode with Networking:** AEGIS services aren't registered for Safe Mode, so the gate stays closed there. `aegis-rescue` still works, because it needs no network.

### 6.2 Restart and mutual repair
- SCM failure actions: restart after 0 s, 1 s, 5 s, repeating indefinitely (reset period 1 day).
- Core and Sentinel heartbeat each other over a named pipe every **1 s**. Either one restarts the other through SCM.
- Each binary **embeds a copy of the other binary and of the WinDivert files**. On startup and every 60 s, it checks their SHA-256 hashes, ACLs, and service registry entries (`HKLM\SYSTEM\CurrentControlSet\Services\AegisCore|AegisSentinel|WinDivert`, watched with `RegNotifyChangeKeyValue`) and **restores anything changed**.
- Sentinel subscribes to WFP filter changes (`FwpmFilterSubscribeChanges0`) and **re-adds deleted gate filters within 1 s**.

### 6.3 Access-control speed bumps
These are not security boundaries, because SeDebugPrivilege and SeTakeOwnershipPrivilege override them. They exist so the casual `taskkill`, `sc stop`, and "delete the folder" attempts fail and the remaining attack has to be multi-step:
- Service DACLs deny `SERVICE_STOP`, `SERVICE_CHANGE_CONFIG`, `DELETE`, and `WRITE_DAC` to Administrators and Users.
- Process DACLs deny `PROCESS_TERMINATE` to Administrators (bypassed by elevated debug tools, but `taskkill` without debug privilege fails).
- Install directories: Administrators get read and execute only, SYSTEM gets full control, and an explicit DENY on delete. Binaries are held open with `FILE_SHARE_READ` only.
- WFP provider, sublayer, and filters carry security descriptors that grant delete only to SYSTEM.

### 6.4 Hosts file (defense in depth)
Sentinel keeps a delimited `# AEGIS BEGIN/END` section in `%SystemRoot%\System32\drivers\etc\hosts` with about 10k top core and platform domains mapped to `0.0.0.0`, and restores it if edited. It works for paths A and B even if DPI is unavailable (LIMP mode).

### 6.5 Browser policies (enforced and re-applied by Sentinel)

| Browser | Policies |
|---|---|
| Chrome / Edge / Brave / Chromium (`HKLM\SOFTWARE\Policies\…`) | `DnsOverHttpsMode=off`, `EncryptedClientHelloEnabled=false`, `QuicAllowed=false`, `ForceGoogleSafeSearch=true`, `ForceYouTubeRestrict=0`, `ExtensionInstallBlocklist=[VPN extension IDs]`, Edge: Bing strict SafeSearch, disable built-in VPN/Secure Network where a policy exists |
| Firefox (`policies.json` + `HKLM\SOFTWARE\Policies\Mozilla\Firefox`) | `DNSOverHTTPS {Enabled:false, Locked:true}`, prefs `network.dns.echconfig.enabled=false`, `network.http.http3.enable=false` (locked), extension blocklist |
| Opera | VPN disabled; `sec-tunnel.com` blocked at the network level regardless |

Portable or unmanaged browsers ignore these policies, but the **network-layer rules (§3) still apply to them**.

---

## 7. Failover & Anti-Brick

### 7.1 Principle
**Attack → stay closed. Bug → recover automatically.** AEGIS tells them apart with evidence an impulse attacker can't cheaply fake:
- A **crash** leaves a crash record. Core's panic and exception handler writes `crash-<ts>.json` before exiting. A process **killed** from outside can't write one.
- **"Is it us?"**: a *differential probe* (§8.3) compares traffic through AEGIS with traffic that bypasses AEGIS.
- **Integrity first:** before any failover, Sentinel verifies and repairs every binary, driver, and registry entry. Tampering is fixed and retried; it never triggers failover.

### 7.2 Network state machine (owned by Sentinel)

```mermaid
stateDiagram-v2
    [*] --> OBSERVE: "fresh install"
    OBSERVE --> NORMAL: "aegis enforce"
    NORMAL --> RECOVERING: "Core heartbeat lost / dynamic permit gone"
    RECOVERING --> NORMAL: "Core back + probes pass"
    RECOVERING --> LIMP: "bug evidence persists (see table)"
    NORMAL --> LIMP: "differential probe: AEGIS is breaking traffic"
    LIMP --> NORMAL: "canary retry every 5 min passes"
    NORMAL --> MAINTENANCE: "emergency code (pause) / unseal confirmed"
    LIMP --> MAINTENANCE: "emergency code (pause)"
    MAINTENANCE --> NORMAL: "pause expires / aegis lock / aegis seal"
```

| State | Internet | Blocking in effect |
|---|---|---|
| `OBSERVE` | Normal | **None.** Verdicts are logged only (rollout, §12). |
| `NORMAL` | Normal | Full: DPI, QUIC rule, DNS, ECH, hosts, policies. |
| `RECOVERING` | **Blocked** (gate closed) | Everything (nothing passes). Usually lasts ≤ 2 s. |
| `LIMP` | Normal (Sentinel's dynamic permit) | Degraded: **hosts file, browser policies, WFP QUIC block, Sentinel-side DNS sinkhole for system DNS**. No DPI. |
| `MAINTENANCE` | Normal | None. Time-boxed. Re-seals automatically. |

### 7.3 Failover triggers

| # | Situation | Evidence required | Action |
|---|---|---|---|
| F1 | Core killed or suspended | Heartbeat lost, **no** crash record | `RECOVERING`. SCM and Sentinel restart Core (≈1 s). **Never leads to LIMP.** |
| F2 | Core crash loop | ≥ 5 crash records in 5 min **and** integrity verified | `LIMP` after the hold time (below) |
| F3 | WinDivert won't load | Core reports `DRIVER_LOAD_FAILED`; Sentinel reinstalls the driver files and service key, retries 3× | `LIMP` after the hold time |
| F4 | AEGIS breaks connectivity while running (parser bug, VPN incompatibility) | Differential probe: filtered path fails **and** exempt path succeeds on ≥ 2 of 3 protected targets, 3 rounds in a row (~90 s) | `LIMP` after the hold time (below) |
| F5 | Sentinel itself crash-loops | SCM restarts it. With no Sentinel, Core keeps running normally; if both are down, the gate stays closed | **Emergency code** (§9) or the manual recovery path |
| F6 | False-positive block on one site | User-visible | `aegis appeal` (heuristic and sync blocks only, §4.5) |

**LIMP hold time (F2, F3, F4)** rises with use to discourage abuse: 1st entry in 24 h waits **3 min**, 2nd **10 min**, 3rd and later **30 min**. A real bug costs at most 30 minutes offline (or use the emergency code). Faking one requires deliberately breaking the driver, Core, or probe path in a way that survives automatic repair and waiting through the hold time.

**Leaving LIMP:** every 5 min, Sentinel runs a canary. It restarts Core in full mode for 60 s while probing. If probes pass, the state goes to `NORMAL`; if they fail, it returns to `LIMP`. Every LIMP entry is logged with its cause and shown in `aegis status`.

### 7.4 Guarantees
- **No Windows reinstall, ever.** AEGIS installs no boot-start driver, no WDAC policy, no BIOS changes, and no system file modifications beyond the hosts section and browser policy keys. Every artifact can be removed by `aegis-rescue` or the uninstaller.
- **Burn-in:** for the first **7 days** after `aegis enforce`, the unseal cooldown is **15 minutes** instead of 48 hours, so early bugs can't trap you. After that it arms automatically, or immediately with `aegis arm-now`.
- **Manual recovery path:** `RECOVERY.md` documents removal from Safe Mode for the case where both services and the emergency-code record are destroyed. It needs ownership changes, service deletion, and WFP provider deletion. It's deliberately tedious, but it never requires reinstalling Windows.

### 7.5 Residual risks (accepted, software-only)
| Bypass | Effort |
|---|---|
| Take ownership, disable both services and their repair loops, and delete the WFP provider with custom code | High (≈1 h+, custom tooling) |
| Boot another OS and delete files offline | High (reboot, external media) |
| VM or Windows Sandbox running its own VPN | Medium-high (setup) |
| Custom WinDivert program at equal priority faking a "bug" to reach LIMP | High (custom code, still subject to LIMP hold times) |
| Remote HTTPS proxy set inside the browser (when `--lock-browser-proxy` is off) | Medium (needs a TLS proxy server) |

---

## 8. Timers, Clock & Health Probes

### 8.1 Trustworthy elapsed time (used by every timer)
- **While running:** elapsed time comes from the monotonic clock (`QueryUnbiasedInterruptTime`). Changing the system clock has no effect.
- **While powered off or asleep:** that gap counts **only if verified by network time**. At boot, Sentinel reads the HTTPS `Date` header from ≥ 3 independent protected hosts (`google.com`, `microsoft.com`, `cloudflare.com`) through the normal stack (VPN included). The readings must agree within 2 minutes, and the time since the last network-verified checkpoint is credited. Without verification, offline time counts as **zero**.
- Checkpoints are written every 60 s to `state.seal` (AES-256-GCM plus HMAC-SHA256) with a registry mirror.
- **Missing, corrupt, or inconsistent state means `SEALED` with all timers reset.** Tampering can only make things *stricter*.

### 8.2 Timer table

| Timer | Duration |
|---|---|
| Unseal cooldown (armed) | **48 h** |
| Unseal cooldown (burn-in) | 15 min |
| Unseal confirm window | 2 h, then re-seals automatically |
| Emergency pause | 2 h, then re-seals automatically |
| Trusted Tunnel App add/re-enroll | 30 min |
| Heuristic appeal | 24 h |
| LIMP hold | 3 / 10 / 30 min (escalating per 24 h) |
| LIMP canary retry | every 5 min |

`aegis lock` cancels **every pending relaxation timer** instantly, without a challenge.

### 8.3 Health probes (differential "is it us?" test)
- **Targets:** only protected-allowlist hosts (e.g. `https://www.google.com/generate_204`, `https://www.youtube.com/generate_204`, `https://cp.cloudflare.com/`, `http://www.msftconnecttest.com/connecttest.txt`). These can never be blocked by the user, so the probe can't be gamed with `aegis block`.
- **Filtered path:** Sentinel connects from an ordinary ephemeral port, so the traffic goes through the gate's dynamic permit and WinDivert DPI exactly like browser traffic.
- **Exempt path:** Sentinel connects from reserved local ports **49990–49999**. To prevent other apps from abusing those WinDivert-exempt ports, WFP installs a persistent weight-22 `BLOCK` on local ports `49990–49999` for all apps and a persistent weight-25 `PERMIT` scoped strictly to `AegisSentinel.exe`'s App ID.
- **Proxy-aware (`LocalSystem` SID scan):** Because Sentinel runs as `LocalSystem`, it discovers the logged-in user's active loopback proxy by scanning `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (skipping `.DEFAULT` and `*_Classes`), and runs both probe paths (and `FetchNetTime`) **through that proxy** when enabled.
- **Interval:** every 30 s in `NORMAL`. If both paths fail, the network is down and it isn't AEGIS's fault, so nothing happens.

---

## 9. Emergency Code (Break-Glass)

- **Generation at install:** 160 random bits, shown **once** as `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (Crockford Base32), with a printable page. The installer requires the code to be **typed back** before continuing, then wipes it from memory. **Hand it to a trusted person.**
- **Storage:** only an **Argon2id** hash (64 MiB, t=3, random salt) is stored, in two places: `C:\ProgramData\Aegis\recovery.json` and `HKLM\SOFTWARE\Aegis\Recovery`. Either copy is enough.
- **Use:** `aegis-rescue.exe` runs elevated with **no AEGIS service running, no network, and in Safe Mode**. After 5 wrong attempts it backs off exponentially.
  1. **Pause 2 h**: enters `MAINTENANCE` (or, if services are dead, removes the gate filters until the next successful Core start).
  2. **Full uninstall**: removes services, WFP provider and filters, hosts section, browser policies, files, and state.
- **The code is single-use.** After a pause, re-sealing generates **a new code**, which must be typed back and handed over again.

---

## 10. Odysseus Unseal (Planned Uninstall)

```mermaid
stateDiagram-v2
    [*] --> SEALED
    SEALED --> COOLDOWN: "aegis unseal-request + challenge"
    COOLDOWN --> SEALED: "aegis lock (instant)"
    COOLDOWN --> CONFIRM_WINDOW: "48 h elapsed (15 min during burn-in)"
    CONFIRM_WINDOW --> SEALED: "2 h expired / aegis lock"
    CONFIRM_WINDOW --> UNSEALED: "aegis unseal-confirm + challenge"
    UNSEALED --> SEALED: "aegis seal"
```

- **Challenge:** 5 segments × 100 random characters (unambiguous alphabet, no `0/O/1/l/I`), read in raw console mode one key at a time. A typo resets **only the current segment**. Paste or bursts (< 18 ms between keys, or multi-character input events) regenerate the segment.
- The challenge is **friction**. The **48-hour delay is the real defense**.
- `UNSEALED` lets you run `scripts\uninstall.ps1` / `aegis uninstall`, which removes everything (same scope as the rescue uninstall).
- **Server-side IPC enforcement:** All privileged pipe commands (`unseal-request`, `unseal-confirm`, `appeal`, `tunnel add`) use server-issued challenge tokens with server-enforced minimum human typing elapsed time (`len * 20 ms`), and `pause-2h` verifies the emergency code inside `AegisSentinel` directly.

---

## 11. CLI

| Command | Gate | Purpose |
|---|---|---|
| `aegis status` | — | Network state, unseal state, timers, LIMP history, trusted apps, probe health, block counters |
| `aegis test <domain>` | — | Dry-run classification with the verdict and the stage that decided it |
| `aegis log [--blocked]` | — | Recent verdicts (domain, process, path A–D) |
| `aegis vpn-check` | — | Detects TUN adapters and loopback proxies, then runs probes through each, confirming YouTube works and a known-blocked test domain is refused |
| `aegis block <domain>` | Instant | Permanent, append-only addition |
| `aegis appeal <domain>` | 150-char + 24 h | Heuristic and sync false positives only |
| `aegis tunnel add/list` | 150-char + 30 min (add) | Trusted Tunnel Apps |
| `aegis enforce` | — | `OBSERVE` to `NORMAL` (starts burn-in) |
| `aegis arm-now` | — | Ends burn-in early (48 h cooldown from now on) |
| `aegis unseal-request` / `unseal-confirm` | 500-char + 48 h / 500-char | Planned unseal |
| `aegis lock` | Instant | Cancels every pending relaxation |
| `aegis-rescue` | Emergency code | Pause 2 h or full uninstall |

---

## 12. Rollout Plan

1. **Build and unit test** (`go test ./...`), see §14.
2. **Install in `OBSERVE`** for ~48 h. Nothing is blocked or gated; every verdict is logged. Review `aegis log` for false positives, VPN/proxy quirks, and probe health. Run `aegis vpn-check` with each VPN/proxy setup you use.
3. **`aegis enforce`**: full blocking plus the 7-day **burn-in** (15-min unseal, emergency code available).
4. **Day 8**: armed automatically (48-hour unseal).

---

## 13. Repository Layout

```text
d:\Blocker\
├── SPEC.md  RECOVERY.md  go.mod
├── cmd\
│   ├── aegis-core\        # Core service
│   ├── aegis-sentinel\    # Sentinel service
│   ├── aegis\             # CLI
│   └── aegis-rescue\      # Emergency-code recovery tool
├── internal\
│   ├── windivert\         # syscall bindings, batched recv/send, filter strings
│   ├── flow\              # flow table, FLOW-layer process attribution, TCP reassembly
│   ├── proto\             # tls (ClientHello/SNI/ECH outer), http, socks5, dns (parse + forge)
│   ├── classify\          # normalizer, suffix trie, decision order, heuristics
│   ├── lists\             # compiled core, platform, TLD, allowlist, ECH names, VPN extension IDs
│   ├── store\             # rules.aegis + state.seal (AES-GCM/HMAC), registry mirror
│   ├── wfp\               # fwpuclnt bindings: provider, sublayer, gate, dynamic session, change subscription
│   ├── guard\             # DACLs, integrity + embedded-copy repair, hosts, browser policies, registry watch
│   ├── failover\          # network state machine, crash records, probes, LIMP, canary
│   ├── odysseus\          # unseal state machine, challenges, trustworthy clock
│   ├── recovery\          # emergency code generation, Argon2id verification
│   └── ipc\               # named-pipe protocol (Core⇄Sentinel, CLI⇄Sentinel)
├── third_party\windivert\ # WinDivert 2.2 x64 (dll, sys, license)
└── scripts\               # build.ps1, install.ps1, uninstall.ps1
```

Dependencies: Go standard library, `golang.org/x/sys/windows`, `golang.org/x/crypto/argon2`, `golang.org/x/net/idna`. Antivirus note: Defender may flag WinDivert as a "hacktool", so `install.ps1` adds path exclusions for `C:\Program Files\Aegis`.

---

## 14. Verification

| Area | Tests |
|---|---|
| Parsers | Captured and synthetic ClientHellos (TLS 1.2/1.3, post-quantum 2-segment, randomized extensions, ECH outer), 1-byte fragmentation, out-of-order and overlapping segments with decoys, HTTP `CONNECT`, SOCKS5 ATYP 1/3/4, DNS A/AAAA/HTTPS over UDP and TCP, malformed inputs (must fail closed, never panic: fuzzed with `go test -fuzz`) |
| Classification | YouTube and Google domains → `ALLOW_PROTECTED`; `youtube.com.evil.xxx` → blocked; platform domains → `BLOCK_PLATFORM`; mirrors → `BLOCK_HEURISTIC`; Scunthorpe-style names (`essex.ac.uk`, `analytics.google.com`, `cockpit-project.org`) → allowed |
| Timers | Clock jumps give zero credit; offline gap credited only with a network-verified `Date`; corrupt state → `SEALED`; `aegis lock` cancels everything |
| Failover | Killed Core → `RECOVERING`, never `LIMP`; injected crash records → `LIMP` with escalating holds; simulated DPI blackhole → differential probe → `LIMP` within ~90 s; canary restores `NORMAL` |
| Gate | Kill Core → no outbound traffic within 1 s; delete gate filter → re-added within 1 s; restart → traffic restored |
| Rescue | Works with both services stopped, offline, and in Safe Mode; code is single-use; full uninstall leaves no WFP objects, services, policies, or hosts section |
| Live VPN matrix (`OBSERVE`, then `NORMAL`) | v2rayN/xray system proxy, sing-box/Hiddify TUN, WireGuard, Hysteria2, Psiphon. For each: YouTube plays, x.com/reddit.com/4chan.org and adult test domains are refused |
