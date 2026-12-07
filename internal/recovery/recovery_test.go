package recovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateHashAndVerifyCode(t *testing.T) {
	code, err := GenerateCode()
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	parts := strings.Split(code, "-")
	if len(parts) != 8 {
		t.Fatalf("expected 8 hyphen groups, got %q", code)
	}
	for _, p := range parts {
		if len(p) != 5 {
			t.Fatalf("expected 5 chars per group, got %q", code)
		}
	}

	rec, err := HashCode(code)
	if err != nil {
		t.Fatalf("HashCode failed: %v", err)
	}

	now := time.Now().UTC()
	// Lowercase, missing hyphens, O->0 ambiguity should still verify per Crockford Base32
	ok, _, err := VerifyCode(&rec, strings.ToLower(strings.ReplaceAll(code, "-", "")), now)
	if err != nil || !ok {
		t.Fatalf("expected valid code to verify, ok=%v err=%v", ok, err)
	}

	// Wrong attempts trigger backoff after MaxFreeAttempts
	for i := 0; i <= MaxFreeAttempts; i++ {
		ok, wait, _ := VerifyCode(&rec, "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA", now)
		if ok || wait != 0 {
			t.Fatalf("unexpected result on attempt %d: ok=%v wait=%v", i, ok, wait)
		}
	}
	// Next attempt inside backoff must be rate-limited
	ok, wait, err := VerifyCode(&rec, code, now)
	if ok || err == nil || wait <= 0 {
		t.Fatalf("expected rate limit after %d failures, got ok=%v wait=%v err=%v", MaxFreeAttempts+1, ok, wait, err)
	}
}

func TestEmergencyCodeReusableAcrossMultiplePauses(t *testing.T) {
	code, err := GenerateCode()
	if err != nil {
		t.Fatalf("GenerateCode failed: %v", err)
	}
	rec, err := HashCode(code)
	if err != nil {
		t.Fatalf("HashCode failed: %v", err)
	}

	recPath := filepath.Join(t.TempDir(), "recovery.json")
	if err := SaveRecord(rec, recPath); err != nil {
		t.Fatalf("SaveRecord failed: %v", err)
	}

	// Simulate 3 separate pauses: verify code, save record back (without deleting), confirm intact.
	now := time.Now().UTC()
	for pause := 1; pause <= 3; pause++ {
		loaded, err := LoadRecord(recPath)
		if err != nil {
			t.Fatalf("pause %d: LoadRecord failed: %v", pause, err)
		}
		ok, wait, err := VerifyCode(&loaded, code, now)
		if err != nil || !ok || wait != 0 {
			t.Fatalf("pause %d: expected reusable code verification to pass, got ok=%v wait=%v err=%v", pause, ok, wait, err)
		}
		if err := SaveRecord(loaded, recPath); err != nil {
			t.Fatalf("pause %d: SaveRecord failed: %v", pause, err)
		}
		if _, err := os.Stat(recPath); err != nil {
			t.Fatalf("pause %d: recovery file missing after pause: %v", pause, err)
		}
	}
}
