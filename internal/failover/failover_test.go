package failover

import (
	"testing"
	"time"

	"aegis/internal/store"
)

func TestKillNeverEntersLimp_CrashLoopEscalates(t *testing.T) {
	ctrl := NewController(store.ModeNormal, nil)
	now := time.Now().UTC()

	// F1: External kill (0 crash records) -> RECOVERING, NEVER LIMP even repeatedly
	for i := 0; i < 20; i++ {
		m := ctrl.HandleHeartbeatLost(now.Add(time.Duration(i)*time.Minute), nil, true)
		if m != store.ModeRecovering {
			t.Fatalf("external kill must stay RECOVERING, got %s", m)
		}
	}

	// F2: 5 crash records in 5 min -> enters hold (3m on 1st occurrence), then LIMP
	crashes := make([]CrashRecord, 5)
	for i := range crashes {
		crashes[i] = CrashRecord{Timestamp: now.Add(time.Duration(i) * 10 * time.Second), Reason: "panic"}
	}
	m := ctrl.HandleHeartbeatLost(now.Add(1*time.Minute), crashes, true)
	if m != store.ModeRecovering {
		t.Fatalf("expected RECOVERING during 3m hold, got %s", m)
	}
	// Still inside 3m hold at +2m
	m = ctrl.HandleHeartbeatLost(now.Add(3*time.Minute), crashes, true)
	if m != store.ModeRecovering {
		t.Fatalf("expected RECOVERING before hold expires, got %s", m)
	}
	// After 3m hold expires -> LIMP
	m = ctrl.HandleHeartbeatLost(now.Add(4*time.Minute+5*time.Second), crashes, true)
	if m != store.ModeLimp {
		t.Fatalf("expected LIMP after 3m hold, got %s", m)
	}

	// Next entry within 24h should escalate to 10m
	if d := ctrl.LimpHoldDuration(now.Add(10 * time.Minute)); d != 10*time.Minute {
		t.Fatalf("expected 10m escalating hold on 2nd LIMP, got %v", d)
	}
}

func TestDifferentialProbeF4AndCanaryRecovery(t *testing.T) {
	ctrl := NewController(store.ModeNormal, nil)
	now := time.Now().UTC()

	broken := ProbeReport{FilteredOK: 0, ExemptOK: 3, BrokenByUs: true}
	healthy := ProbeReport{FilteredOK: 3, ExemptOK: 3, BrokenByUs: false}

	// 2 rounds -> still NORMAL
	ctrl.ProcessProbe(now, broken)
	if ctrl.ProcessProbe(now.Add(30*time.Second), broken) != store.ModeNormal {
		t.Fatal("should require 3 rounds")
	}
	// 3rd round starts 3m escalating hold -> still NORMAL during hold
	if m := ctrl.ProcessProbe(now.Add(60*time.Second), broken); m != store.ModeNormal {
		t.Fatalf("expected hold before LIMP on F4, got %s", m)
	}
	// After 3m hold expires -> LIMP
	if m := ctrl.ProcessProbe(now.Add(4*time.Minute+5*time.Second), broken); m != store.ModeLimp {
		t.Fatalf("expected LIMP after 3m F4 hold, got %s", m)
	}

	// Canary starts after 5 minutes
	if ctrl.ShouldStartCanary(now.Add(7 * time.Minute)) {
		t.Fatal("canary should not start before 5m")
	}
	if !ctrl.ShouldStartCanary(now.Add(10 * time.Minute)) {
		t.Fatal("canary should start after 5m")
	}
	// Canary probe passes -> returns to NORMAL
	if m := ctrl.ProcessProbe(now.Add(10*time.Minute+5*time.Second), healthy); m != store.ModeNormal {
		t.Fatalf("expected canary success to restore NORMAL, got %s", m)
	}
}

func TestParseWindowsProxyServer(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:10809", "http://127.0.0.1:10809"},
		{"http://localhost:8080", "http://localhost:8080"},
		{"http=127.0.0.1:10809;https=127.0.0.1:10809", "http://127.0.0.1:10809"},
		{"https=127.0.0.1:8443;socks=127.0.0.1:10808", "http://127.0.0.1:8443"},
		{"socks=[::1]:10808", "socks5://[::1]:10808"},
		{"socks5=127.0.0.1:10808", "socks5://127.0.0.1:10808"},
		{"192.168.1.50:8080", ""},
		{"http=192.168.1.50:8080;https=192.168.1.50:8080", ""},
		{"", ""},
	}
	for _, tc := range cases {
		u := parseWindowsProxyServer(tc.in)
		var got string
		if u != nil {
			got = u.String()
		}
		if got != tc.want {
			t.Fatalf("parseWindowsProxyServer(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
