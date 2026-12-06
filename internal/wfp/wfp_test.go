package wfp

import (
	"testing"
	"unsafe"
)

func TestWFPStructABISizes(t *testing.T) {
	if got := unsafe.Sizeof(Session0{}); got != 72 {
		t.Fatalf("Session0 size mismatch: got %d, want 72", got)
	}
	if got := unsafe.Sizeof(Provider0{}); got != 64 {
		t.Fatalf("Provider0 size mismatch: got %d, want 64", got)
	}
	if got := unsafe.Sizeof(SubLayer0{}); got != 72 {
		t.Fatalf("SubLayer0 size mismatch: got %d, want 72", got)
	}
	if got := unsafe.Sizeof(Action0{}); got != 20 {
		t.Fatalf("Action0 size mismatch: got %d, want 20", got)
	}
	if got := unsafe.Sizeof(FilterCondition0{}); got != 40 {
		t.Fatalf("FilterCondition0 size mismatch: got %d, want 40", got)
	}
	if got := unsafe.Sizeof(Filter0{}); got != 200 {
		t.Fatalf("Filter0 size mismatch: got %d, want 200", got)
	}
	var f Filter0
	if off := unsafe.Offsetof(f.LayerKey); off != 64 {
		t.Fatalf("Filter0.LayerKey offset = %d, want 64", off)
	}
	if off := unsafe.Offsetof(f.Action); off != 128 {
		t.Fatalf("Filter0.Action offset = %d, want 128", off)
	}
	if off := unsafe.Offsetof(f.RawContext); off != 152 {
		t.Fatalf("Filter0.RawContext offset = %d, want 152", off)
	}
	if off := unsafe.Offsetof(f.FilterId); off != 176 {
		t.Fatalf("Filter0.FilterId offset = %d, want 176", off)
	}
}

func TestDeterministicTunnelGUIDNoCollision(t *testing.T) {
	a := deterministicTunnelGUID(`C:\Program Files\App1\xray.exe`, 4)
	b := deterministicTunnelGUID(`C:\Program Files\App2\xray.exe`, 4)
	c := deterministicTunnelGUID(`C:\Program Files\App1\xray.exe`, 6)
	if a == b || a == c || b == c {
		t.Fatalf("tunnel GUID collision: a=%v b=%v c=%v", a, b, c)
	}
}
