package store

import (
	"testing"
	"time"
)

func TestSealAndTamperResetsToSealed(t *testing.T) {
	mb := NewMemoryBackend()
	mgr := NewManager(mb, []byte("test-seed"))

	st := PersistentState{
		Version:           1,
		NetMode:           ModeNormal,
		UnsealState:       UnsealCooldown,
		CooldownElapsedNs: int64(10 * time.Hour),
		CooldownTargetNs:  int64(48 * time.Hour),
		TrustedApps:       []TrustedApp{{Name: "xray.exe", SHA256: "abc"}},
	}
	if err := mgr.SealState(st); err != nil {
		t.Fatalf("SealState failed: %v", err)
	}

	loaded, ok := mgr.LoadState()
	if !ok || loaded.UnsealState != UnsealCooldown || loaded.CooldownElapsedNs != st.CooldownElapsedNs {
		t.Fatalf("LoadState mismatch: ok=%v loaded=%+v", ok, loaded)
	}

	// Corrupt primary -> must reset timers to SEALED while preserving ModeNormal & TrustedApps!
	_ = mb.WritePrimary(StateFileName, []byte("corrupted"))
	tampered, ok := mgr.LoadState()
	if ok {
		t.Fatal("expected ok=false on corrupted primary")
	}
	if tampered.UnsealState != UnsealSealed || tampered.CooldownElapsedNs != 0 || tampered.NetMode != ModeNormal || len(tampered.TrustedApps) != 1 {
		t.Fatalf("expected reset to SEALED preserving ModeNormal, got %+v", tampered)
	}
}

func TestRulesMirrorRecovery(t *testing.T) {
	mb := NewMemoryBackend()
	mgr := NewManager(mb, []byte("test-seed"))

	db := RulesDB{Version: 1, UserBlocks: []string{"example-bad.com"}}
	if err := mgr.SaveRules(db); err != nil {
		t.Fatalf("SaveRules failed: %v", err)
	}

	// Wipe primary; LoadRules must recover from mirror
	_ = mb.WritePrimary(RulesFileName, []byte("bad"))
	got, ok := mgr.LoadRules()
	if !ok || len(got.UserBlocks) != 1 || got.UserBlocks[0] != "example-bad.com" {
		t.Fatalf("expected mirror recovery, got ok=%v db=%+v", ok, got)
	}
}
