package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncHostsSection(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "hosts")
	initial := "127.0.0.1 localhost\r\n"
	if err := os.WriteFile(tmp, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}

	if err := SyncHostsSection(tmp, []string{"custom-test.com"}, true); err != nil {
		t.Fatalf("SyncHostsSection enable failed: %v", err)
	}
	b, _ := os.ReadFile(tmp)
	s := string(b)
	if !strings.Contains(s, "127.0.0.1 localhost") ||
		!strings.Contains(s, "0.0.0.0 pornhub.com") ||
		!strings.Contains(s, "0.0.0.0 x.com") ||
		!strings.Contains(s, "127.0.22.44 4chan.org") ||
		!strings.Contains(s, "127.0.22.44 www.reddit.com") ||
		!strings.Contains(s, "0.0.0.0 custom-test.com") {
		t.Fatalf("unexpected hosts content:\n%s", s)
	}

	// Disable must remove AEGIS section while keeping localhost
	if err := SyncHostsSection(tmp, nil, false); err != nil {
		t.Fatalf("SyncHostsSection disable failed: %v", err)
	}
	b2, _ := os.ReadFile(tmp)
	s2 := string(b2)
	if !strings.Contains(s2, "127.0.0.1 localhost") || strings.Contains(s2, "AEGIS BEGIN") || strings.Contains(s2, "pornhub.com") {
		t.Fatalf("hosts section not cleanly stripped:\n%s", s2)
	}
}

func TestRepairAssetIfCorrupt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bin", "AegisCore.exe")
	orig := []byte("valid-binary-bytes-v1")
	if rep, err := RepairAssetIfCorrupt(p, orig); err != nil || !rep {
		t.Fatalf("expected initial write repair=true, got rep=%v err=%v", rep, err)
	}
	if rep, err := RepairAssetIfCorrupt(p, orig); err != nil || rep {
		t.Fatalf("expected intact binary repair=false, got rep=%v err=%v", rep, err)
	}
	_ = os.WriteFile(p, []byte("tampered"), 0755)
	if rep, err := RepairAssetIfCorrupt(p, orig); err != nil || !rep {
		t.Fatalf("expected tampered binary repair=true, got rep=%v err=%v", rep, err)
	}
	got, _ := os.ReadFile(p)
	if string(got) != string(orig) {
		t.Fatalf("repaired contents mismatch: %q", string(got))
	}
}

func TestUpdateProxyOverridePreservesLocalLast(t *testing.T) {
	enabled := updateProxyOverride("localhost;127.*;<local>", true)
	if !strings.HasSuffix(enabled, ";<local>") {
		t.Fatalf("expected <local> at end when enabled, got %q", enabled)
	}
	if !strings.Contains(enabled, "reddit.com") || !strings.Contains(enabled, "*.4chan.org") {
		t.Fatalf("expected mixed tokens added, got %q", enabled)
	}
	disabled := updateProxyOverride(enabled, false)
	if disabled != "localhost;127.*;<local>" {
		t.Fatalf("expected clean restore on disable, got %q", disabled)
	}
}
