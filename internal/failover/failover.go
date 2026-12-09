package failover

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aegis/internal/store"
	"golang.org/x/sys/windows/registry"
)

const (
	CrashWindow         = 5 * time.Minute
	CrashThreshold      = 5
	ProbeInterval       = 30 * time.Second
	ProbeFailureRounds  = 3
	ProbeMinTargetFails = 2
	CanaryInterval      = 5 * time.Minute
	CanaryGracePeriod   = 60 * time.Second
	LimpWindow          = 24 * time.Hour

	ExemptPortMin = 49990
	ExemptPortMax = 49999
)

type CrashRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Reason    string    `json:"reason"`
	Stack     string    `json:"stack,omitempty"`
}

func WriteCrashRecord(dir string, rec CrashRecord) error {
	if dir == "" {
		dir = store.DefaultProgramDataDir
	}
	crashDir := filepath.Join(dir, "crashes")
	if err := os.MkdirAll(crashDir, 0700); err != nil {
		return err
	}
	name := fmt.Sprintf("crash-%d.json", rec.Timestamp.UTC().UnixNano())
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(crashDir, name), data, 0600)
}

func ReadRecentCrashRecords(dir string, since time.Time) []CrashRecord {
	if dir == "" {
		dir = store.DefaultProgramDataDir
	}
	crashDir := filepath.Join(dir, "crashes")
	entries, err := os.ReadDir(crashDir)
	if err != nil {
		return nil
	}
	var out []CrashRecord
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(crashDir, e.Name()))
		if err != nil {
			continue
		}
		var rec CrashRecord
		if json.Unmarshal(b, &rec) == nil && !rec.Timestamp.Before(since) {
			out = append(out, rec)
		}
	}
	return out
}

type ProbeTargetResult struct {
	URL           string
	FilteredOK    bool
	ExemptOK      bool
	FilteredError string
	ExemptError   string
}

type ProbeReport struct {
	Timestamp  time.Time
	FilteredOK int
	ExemptOK   int
	BrokenByUs bool // true when >= 2 targets fail filtered while succeeding exempt (§7.3 F4)
	Results    []ProbeTargetResult
}

type Prober interface {
	RunRound(ctx context.Context) ProbeReport
}

type RealProber struct {
	mu      sync.Mutex
	nextIdx int
}

var ProbeTargets = []string{
	"https://www.google.com/generate_204",
	"https://www.youtube.com/generate_204",
	"https://cp.cloudflare.com/",
}

func (p *RealProber) allocExemptPort() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	span := ExemptPortMax - ExemptPortMin + 1
	port := ExemptPortMin + (p.nextIdx % span)
	p.nextIdx++
	return port
}

func (p *RealProber) RunRound(ctx context.Context) ProbeReport {
	proxyURL := DetectSystemLoopbackProxy()
	rep := ProbeReport{Timestamp: time.Now().UTC()}
	brokenCount := 0

	for _, target := range ProbeTargets {
		r := ProbeTargetResult{URL: target}

		if err := probeOnce(ctx, target, 0, proxyURL); err == nil {
			r.FilteredOK = true
			rep.FilteredOK++
		} else {
			r.FilteredError = err.Error()
		}

		// Try exempt port range 49990-49999
		var exErr error
		for try := 0; try < 3; try++ {
			port := p.allocExemptPort()
			exErr = probeOnce(ctx, target, port, proxyURL)
			if exErr == nil {
				break
			}
		}
		if exErr == nil {
			r.ExemptOK = true
			rep.ExemptOK++
		} else {
			r.ExemptError = exErr.Error()
		}

		if !r.FilteredOK && r.ExemptOK {
			brokenCount++
		}
		rep.Results = append(rep.Results, r)
	}

	rep.BrokenByUs = brokenCount >= ProbeMinTargetFails
	return rep
}

func probeOnce(ctx context.Context, targetURL string, localPort int, proxyURL *url.URL) error {
	dialer := &net.Dialer{Timeout: 6 * time.Second}
	if localPort > 0 {
		dialer.LocalAddr = &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: localPort}
	}
	tr := &http.Transport{
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	return nil
}

// DetectSystemLoopbackProxy scans HKCU and loaded HKEY_USERS\<SID> profiles so
// LocalSystem services (Sentinel) discover the logged-in user's loopback proxy (e.g. 127.0.0.1:10809).
func DetectSystemLoopbackProxy() *url.URL {
	if u := readLoopbackProxyFromKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`); u != nil {
		return u
	}
	sids, err := registry.USERS.ReadSubKeyNames(0)
	if err != nil {
		return nil
	}
	for _, sid := range sids {
		if sid == ".DEFAULT" || len(sid) < 8 || (len(sid) > 8 && sid[len(sid)-8:] == "_Classes") {
			continue
		}
		sub := sid + `\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
		if u := readLoopbackProxyFromKey(registry.USERS, sub); u != nil {
			return u
		}
	}
	return nil
}

func readLoopbackProxyFromKey(root registry.Key, subKey string) *url.URL {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	en, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || en == 0 {
		return nil
	}
	srv, _, err := k.GetStringValue("ProxyServer")
	if err != nil || srv == "" {
		return nil
	}
	return parseWindowsProxyServer(srv)
}

func parseWindowsProxyServer(srv string) *url.URL {
	srv = strings.TrimSpace(srv)
	if srv == "" {
		return nil
	}

	parseLoopbackURL := func(raw, defaultScheme string) *url.URL {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil
		}
		if !hasScheme(raw) {
			if defaultScheme == "" {
				defaultScheme = "http"
			}
			raw = defaultScheme + "://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil
		}
		h := strings.ToLower(u.Hostname())
		if h == "127.0.0.1" || h == "localhost" || h == "::1" {
			return u
		}
		return nil
	}

	if !strings.Contains(srv, ";") && !strings.Contains(srv, "=") {
		return parseLoopbackURL(srv, "http")
	}

	// Windows per-protocol form: "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808"
	byProto := make(map[string]string)
	for _, part := range strings.Split(srv, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		protoName := strings.ToLower(strings.TrimSpace(part[:eq]))
		addr := strings.TrimSpace(part[eq+1:])
		if protoName != "" && addr != "" {
			byProto[protoName] = addr
		}
	}
	for _, cand := range []struct {
		key    string
		scheme string
	}{
		{"http", "http"},
		{"https", "http"},
		{"socks5", "socks5"},
		{"socks", "socks5"},
	} {
		if raw, ok := byProto[cand.key]; ok {
			if u := parseLoopbackURL(raw, cand.scheme); u != nil {
				return u
			}
		}
	}
	return nil
}

func hasScheme(s string) bool {
	return len(s) > 7 && (strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "socks5://") || strings.HasPrefix(s, "socks://"))
}

// Controller manages Sentinel's §7.2 failover state machine.
type Controller struct {
	mu                  sync.Mutex
	mode                store.NetMode
	consecutiveBroken   int
	limpHoldUntil       time.Time
	limpPendingReason   string
	limpHoldActive      bool
	lastCanaryAttempt   time.Time
	canaryRunning       bool
	canaryStarted       time.Time
	limpHistory         []store.LimpEvent
	lastProbe           ProbeReport
	driverFailures      int
}

func NewController(initial store.NetMode, history []store.LimpEvent) *Controller {
	if initial == "" {
		initial = store.ModeObserve
	}
	return &Controller{
		mode:        initial,
		limpHistory: history,
	}
}

func (c *Controller) Mode() store.NetMode {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mode
}

func (c *Controller) LastProbe() ProbeReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastProbe
}

func (c *Controller) LimpHistory() []store.LimpEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]store.LimpEvent(nil), c.limpHistory...)
}

func (c *Controller) SetMode(m store.NetMode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mode = m
	c.consecutiveBroken = 0
	c.limpHoldActive = false
	c.canaryRunning = false
}

// LimpHoldDuration calculates escalating LIMP hold time (3 / 10 / 30 min per 24h) (§7.3).
func (c *Controller) LimpHoldDuration(now time.Time) time.Duration {
	cutoff := now.Add(-LimpWindow)
	recent := 0
	for _, ev := range c.limpHistory {
		if !ev.Timestamp.Before(cutoff) {
			recent++
		}
	}
	switch recent {
	case 0:
		return 3 * time.Minute
	case 1:
		return 10 * time.Minute
	default:
		return 30 * time.Minute
	}
}

// HandleHeartbeatLost evaluates F1 (external kill -> RECOVERING, NEVER LIMP) vs F2 (crash loop -> escalating hold -> LIMP).
func (c *Controller) HandleHeartbeatLost(now time.Time, crashes []CrashRecord, integrityOK bool) store.NetMode {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.mode == store.ModeObserve || c.mode == store.ModeMaintenance || c.mode == store.ModeLimp {
		return c.mode
	}

	// Tampered binaries must be repaired and stay closed; never trigger LIMP (§7.1).
	if !integrityOK {
		c.mode = store.ModeRecovering
		return c.mode
	}

	// Count crashes within CrashWindow
	cutoff := now.Add(-CrashWindow)
	recentCrashes := 0
	for _, cr := range crashes {
		if !cr.Timestamp.Before(cutoff) {
			recentCrashes++
		}
	}

	// F1: Killed externally (no crash records) -> RECOVERING, NEVER LIMP
	if recentCrashes < CrashThreshold {
		c.mode = store.ModeRecovering
		return c.mode
	}

	// F2: Confirmed crash loop -> escalating hold time before LIMP
	if !c.limpHoldActive {
		c.limpHoldActive = true
		c.limpHoldUntil = now.Add(c.LimpHoldDuration(now))
		c.limpPendingReason = fmt.Sprintf("F2 crash loop (%d crashes in 5m)", recentCrashes)
		c.mode = store.ModeRecovering
		return c.mode
	}

	if !now.Before(c.limpHoldUntil) {
		c.enterLimpLocked(now, c.limpPendingReason)
	}
	return c.mode
}

// HandleDriverFailure evaluates F3 (WinDivert failed to load after 3 integrity repairs -> hold -> LIMP).
func (c *Controller) HandleDriverFailure(now time.Time, integrityOK bool) store.NetMode {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !integrityOK || c.mode == store.ModeObserve || c.mode == store.ModeMaintenance {
		return c.mode
	}
	c.driverFailures++
	if c.driverFailures < 3 {
		c.mode = store.ModeRecovering
		return c.mode
	}
	if !c.limpHoldActive {
		c.limpHoldActive = true
		c.limpHoldUntil = now.Add(c.LimpHoldDuration(now))
		c.limpPendingReason = "F3 WinDivert driver load failure after 3 retries"
		c.mode = store.ModeRecovering
		return c.mode
	}
	if !now.Before(c.limpHoldUntil) {
		c.enterLimpLocked(now, c.limpPendingReason)
	}
	return c.mode
}

// ProcessProbe evaluates F4 (differential probe -> 3 consecutive failures -> immediate LIMP).
func (c *Controller) ProcessProbe(now time.Time, rep ProbeReport) store.NetMode {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastProbe = rep

	if c.mode == store.ModeObserve || c.mode == store.ModeMaintenance {
		return c.mode
	}

	if c.mode == store.ModeRecovering && !rep.BrokenByUs && rep.FilteredOK >= 1 {
		c.mode = store.ModeNormal
		c.consecutiveBroken = 0
		c.limpHoldActive = false
		c.driverFailures = 0
		return c.mode
	}

	if c.canaryRunning {
		if !rep.BrokenByUs && rep.FilteredOK >= 2 {
			c.canaryRunning = false
			c.mode = store.ModeNormal
			c.consecutiveBroken = 0
			return c.mode
		}
		if rep.BrokenByUs || now.Sub(c.canaryStarted) >= CanaryGracePeriod {
			c.canaryRunning = false
			c.mode = store.ModeLimp
			return c.mode
		}
		return c.mode
	}

	if rep.BrokenByUs {
		c.consecutiveBroken++
		if c.consecutiveBroken >= ProbeFailureRounds {
			if !c.limpHoldActive {
				c.limpHoldActive = true
				c.limpHoldUntil = now.Add(c.LimpHoldDuration(now))
				c.limpPendingReason = "F4 differential probe: AEGIS breaking filtered traffic"
			}
			if !now.Before(c.limpHoldUntil) {
				c.enterLimpLocked(now, c.limpPendingReason)
			}
		}
	} else {
		c.consecutiveBroken = 0
		if c.mode == store.ModeNormal {
			c.limpHoldActive = false
		}
	}
	return c.mode
}

// ShouldStartCanary reports whether Sentinel should attempt a 5-min LIMP->NORMAL canary (§7.3).
func (c *Controller) ShouldStartCanary(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mode != store.ModeLimp || c.canaryRunning {
		return false
	}
	if !c.lastCanaryAttempt.IsZero() && now.Sub(c.lastCanaryAttempt) < CanaryInterval {
		return false
	}
	c.lastCanaryAttempt = now
	c.canaryRunning = true
	c.canaryStarted = now
	return true
}

func (c *Controller) enterLimpLocked(now time.Time, reason string) {
	c.mode = store.ModeLimp
	c.limpHoldActive = false
	c.consecutiveBroken = 0
	c.driverFailures = 0
	c.lastCanaryAttempt = now
	c.limpHistory = append(c.limpHistory, store.LimpEvent{
		Timestamp: now,
		Reason:    reason,
	})
	if len(c.limpHistory) > 32 {
		c.limpHistory = c.limpHistory[len(c.limpHistory)-32:]
	}
}
