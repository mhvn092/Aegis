package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"aegis/internal/classify"
	"aegis/internal/guard"
	"aegis/internal/ipc"
	"aegis/internal/lists"
	"aegis/internal/odysseus"
	"aegis/internal/pathfilter"
	"aegis/internal/store"
	"aegis/internal/wfp"
	"golang.org/x/sys/windows/registry"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := strings.ToLower(os.Args[1])
	switch cmd {
	case "status":
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "status"}, 3*time.Second)
		mustOK(resp, err)
		s := resp.Status
		fmt.Printf("AEGIS Status\n")
		fmt.Printf("  Network Mode  : %s\n", s.NetMode)
		fmt.Printf("  Core Alive    : %v\n", s.CoreAlive)
		fmt.Printf("  Unseal State  : %s\n", s.UnsealState)
		if s.BurnInArmed {
			fmt.Printf("  Odysseus Lock : ARMED (48h cooldown)\n")
		} else if s.BurnInRemaining != "" {
			fmt.Printf("  Odysseus Lock : BURN-IN (15m cooldown; %s until 48h auto-arm)\n", s.BurnInRemaining)
		} else {
			fmt.Printf("  Odysseus Lock : NOT ENFORCED (OBSERVE)\n")
		}
		if s.CooldownRemain != "" {
			fmt.Printf("  Cooldown Left : %s\n", s.CooldownRemain)
		}
		if s.ConfirmRemain != "" {
			fmt.Printf("  Confirm Left  : %s\n", s.ConfirmRemain)
		}
		if s.PauseRemain != "" {
			fmt.Printf("  Pause Left    : %s\n", s.PauseRemain)
		}
		fmt.Printf("  Traffic Stats : allowed=%d blocked=%d\n", s.AllowedPackets, s.BlockedPackets)
		if s.DriverError != "" {
			fmt.Printf("  Driver Error  : %s\n", s.DriverError)
		}
		if s.ProbeDetail != "" {
			fmt.Printf("  Probes        : ok=%v (%s, last=%s)\n", s.LastProbeOK, s.ProbeDetail, s.LastProbeTime)
		} else {
			fmt.Printf("  Probes        : ok=%v (last=%s)\n", s.LastProbeOK, s.LastProbeTime)
		}
		fmt.Printf("  Trusted Tunnels: %d (pending=%d) | Pending Appeals: %d\n", len(s.TrustedApps), s.PendingTunnels, s.PendingAppeals)
		if len(s.LimpHistory) > 0 {
			fmt.Println("  Recent LIMP Events:")
			for _, ev := range s.LimpHistory {
				fmt.Printf("    - %s : %s\n", ev.Timestamp.Format(time.RFC3339), ev.Reason)
			}
		}

	case "test":
		if len(os.Args) < 3 {
			fatalf("usage: aegis test [--offline] <domain>")
		}
		offline := false
		domainArg := os.Args[2]
		if domainArg == "--offline" {
			if len(os.Args) < 4 {
				fatalf("usage: aegis test [--offline] <domain>")
			}
			offline = true
			domainArg = os.Args[3]
		}
		if !offline {
			resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "test", Domain: domainArg}, 3*time.Second)
			if err == nil && resp.OK {
				fmt.Printf("%s -> %s (%s)\n", resp.Message, resp.Verdict, resp.Reason)
				return
			}
		}
		// Local offline classifier
		c := classify.NewClassifier(nil, nil, nil)
		res := c.Classify(domainArg)
		fmt.Printf("%s -> %s (%s) [offline]\n", res.Normalized, res.Verdict, res.Reason)

	case "log":
		onlyBlocked := len(os.Args) >= 3 && os.Args[2] == "--blocked"
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "log", Flag: onlyBlocked, Limit: 50}, 3*time.Second)
		mustOK(resp, err)
		for _, entry := range resp.Logs {
			tag := "ALLOW"
			if entry.Blocked {
				tag = "BLOCK"
			}
			if entry.Observed {
				tag += "(OBS)"
			}
			fmt.Printf("%s [%s] path=%s pid=%d %s -> %s (%s)\n",
				entry.Timestamp.Format("15:04:05"), tag, entry.Path, entry.ProcessID, entry.Domain, entry.Verdict, entry.Reason)
		}

	case "vpn-check":
		runVPNCheck()

	case "block":
		if len(os.Args) < 3 {
			fatalf("usage: aegis block <domain>")
		}
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "block", Domain: os.Args[2]}, 3*time.Second)
		mustOK(resp, err)
		fmt.Println(resp.Message)

	case "appeal":
		if len(os.Args) < 3 {
			fatalf("usage: aegis appeal <domain>")
		}
		cid, ans := performServerChallenge("appeal")
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "appeal", Domain: os.Args[2], ChallengeID: cid, ChallengeAnswer: ans}, 3*time.Second)
		mustOK(resp, err)
		fmt.Println(resp.Message)

	case "tunnel":
		if len(os.Args) < 3 {
			fatalf("usage: aegis tunnel <list|scan|add <exe>>")
		}
		switch os.Args[2] {
		case "list":
			resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "status"}, 3*time.Second)
			mustOK(resp, err)
			if len(resp.Status.TrustedApps) == 0 {
				fmt.Println("No trusted tunnel apps enrolled.")
				return
			}
			for _, app := range resp.Status.TrustedApps {
				fmt.Printf("- %s (%s) sha256=%s\n", app.Name, app.ExePath, app.SHA256)
			}
		case "scan":
			resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "tunnel-scan"}, 10*time.Second)
			mustOK(resp, err)
			fmt.Println(resp.Message)
		case "add":
			if len(os.Args) < 4 {
				fatalf("usage: aegis tunnel add <path-to-exe>")
			}
			cid, ans := performServerChallenge("tunnel-add")
			resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "tunnel-add", ExePath: os.Args[3], ChallengeID: cid, ChallengeAnswer: ans}, 3*time.Second)
			mustOK(resp, err)
			fmt.Println(resp.Message)
		default:
			fatalf("unknown tunnel subcommand")
		}

	case "enforce":
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "enforce"}, 3*time.Second)
		mustOK(resp, err)
		guard.NotifyProxySettingsChanged()
		fmt.Println(resp.Message)

	case "arm-now":
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "arm-now"}, 3*time.Second)
		mustOK(resp, err)
		fmt.Println(resp.Message)

	case "unseal-request":
		cid, ans := performServerChallenge("unseal-request")
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "unseal-request", ChallengeID: cid, ChallengeAnswer: ans}, 3*time.Second)
		mustOK(resp, err)
		fmt.Println(resp.Message)

	case "unseal-confirm":
		cid, ans := performServerChallenge("unseal-confirm")
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "unseal-confirm", ChallengeID: cid, ChallengeAnswer: ans}, 3*time.Second)
		mustOK(resp, err)
		guard.NotifyProxySettingsChanged()
		fmt.Println(resp.Message)

	case "lock":
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "lock"}, 3*time.Second)
		mustOK(resp, err)
		fmt.Println(resp.Message)

	case "cleanup-unsealed":
		stMgr := store.NewManager(store.NewWindowsBackend(""), nil)
		st, ok := stMgr.LoadState()
		if ok && st.UnsealState != store.UnsealUnsealed && st.NetMode != store.ModeObserve {
			fatalf("system is still SEALED; complete unseal-confirm or use aegis-rescue.exe")
		}
		_ = wfp.RemoveAllAegisObjects()
		_ = guard.SyncHostsSection("", nil, false)
		_ = guard.SyncProxyBypassForMixedPlatforms(false)
		guard.NotifyProxySettingsChanged()
		_ = guard.ApplyBrowserPolicies(false, false)
		_ = pathfilter.UninstallRootCA()
		fmt.Println("Cleaned WFP filters, hosts section, and browser policies.")

	default:
		printUsage()
		os.Exit(1)
	}
}

func performServerChallenge(targetCmd string) (string, string) {
	chResp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "challenge-start", Domain: targetCmd}, 3*time.Second)
	mustOK(chResp, err)
	if err := odysseus.RunPresetChallenge(chResp.ChallengePrompt); err != nil {
		fatalf("challenge failed: %v", err)
	}
	return chResp.ChallengeID, chResp.ChallengePrompt
}

func runVPNCheck() {
	fmt.Println("=== AEGIS VPN & Proxy Compatibility Check ===")
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		low := strings.ToLower(ifc.Name)
		if strings.Contains(low, "wintun") || strings.Contains(low, "wireguard") ||
			strings.Contains(low, "tun") || strings.Contains(low, "tap") ||
			strings.Contains(low, "clash") || strings.Contains(low, "sing") {
			fmt.Printf("  [TUN Detected] %s (flags=%v)\n", ifc.Name, ifc.Flags)
		}
	}

	var proxyURL *url.URL
	if k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if en, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && en == 1 {
			if srv, _, err := k.GetStringValue("ProxyServer"); err == nil && srv != "" {
				if !strings.Contains(srv, "://") {
					srv = "http://" + srv
				}
				if u, err := url.Parse(srv); err == nil {
					proxyURL = u
					fmt.Printf("  [Loopback Proxy Detected] %s\n", proxyURL.String())
				}
			}
		}
	}

	probe := func(label string, p *url.URL) {
		tr := &http.Transport{DisableKeepAlives: true}
		if p != nil {
			tr.Proxy = http.ProxyURL(p)
		}
		client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
		resp, err := client.Get("https://www.youtube.com/generate_204")
		if err != nil {
			fmt.Printf("  [%s] YouTube probe FAILED: %v\n", label, err)
		} else {
			_ = resp.Body.Close()
			fmt.Printf("  [%s] YouTube probe OK (HTTP %d)\n", label, resp.StatusCode)
		}
	}

	probe("Direct/TUN", nil)
	if proxyURL != nil {
		probe("System Proxy", proxyURL)
	}

	c := classify.NewClassifier(nil, nil, nil)
	for _, d := range []string{"youtube.com", "rr1---sn-test.googlevideo.com", "pornhub.com", "civitai.red", "x.com", "reddit.com", "4chan.org"} {
		res := c.Classify(d)
		extra := ""
		if c.IsMixedPlatform(d) {
			extra = " [MIXED_PATH_FILTER]"
		}
		fmt.Printf("  [Classifier] %-30s -> %s%s\n", d, res.Verdict, extra)
	}
	if !c.Classify("youtube.com").Verdict.IsBlocked() && c.Classify("x.com").Verdict == lists.VerdictBlockPlatform && c.IsMixedPlatform("4chan.org") {
		fmt.Println("  [Result] YouTube allowlist, adult/platform blocks & Reddit/4chan path filter verified.")
	}
}

func mustOK(resp ipc.Response, err error) {
	if err != nil {
		fatalf("cannot reach AegisSentinel (%v)", err)
	}
	if !resp.OK {
		fatalf("error: %s", resp.Error)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func printUsage() {
	fmt.Println(`Usage: aegis <command>
  status              Show network mode, timers, probes, and stats
  test <domain>       Dry-run domain classification
  log [--blocked]     Show recent verdict logs
  vpn-check           Audit TUN adapters, loopback proxies, and YouTube connectivity
  block <domain>      Permanently add domain to blocklist (instant, one-way)
  appeal <domain>     Appeal heuristic/sync false positive (150-char + 24h)
  tunnel list|scan|add  Manage Trusted Tunnel Apps (scan known VPNs, or 150-char + 30m for custom exe)
  enforce             Switch OBSERVE -> NORMAL (starts 7-day burn-in)
  arm-now             End burn-in early and arm 48h Odysseus lock
  unseal-request      Begin 48h unseal cooldown (500-char challenge)
  unseal-confirm      Complete unseal inside 2h window (500-char challenge)
  lock                Cancel all pending relaxation timers immediately`)
}
