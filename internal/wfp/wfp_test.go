package wfp

import (
	"net/netip"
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

func TestWFPConstantsAndRangeABI(t *testing.T) {
	if FWPM_FILTER_FLAG_PERSISTENT != 0x00000001 {
		t.Fatalf("FWPM_FILTER_FLAG_PERSISTENT = 0x%x, want 0x1", FWPM_FILTER_FLAG_PERSISTENT)
	}
	if FWP_MATCH_EQUAL != 0 || FWP_MATCH_RANGE != 5 || FWP_MATCH_FLAGS_ALL_SET != 6 {
		t.Fatalf("unexpected match constants: eq=%d range=%d flags=%d", FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_MATCH_FLAGS_ALL_SET)
	}
	if FWP_BYTE_BLOB_TYPE != 12 || FWP_RANGE_TYPE != 0x102 {
		t.Fatalf("unexpected data type constants: blob=%d range=0x%x", FWP_BYTE_BLOB_TYPE, FWP_RANGE_TYPE)
	}
	if got := unsafe.Sizeof(Value0{}); got != 16 {
		t.Fatalf("Value0 size = %d, want 16", got)
	}
	if got := unsafe.Sizeof(Range0{}); got != 32 {
		t.Fatalf("Range0 size = %d, want 32", got)
	}
	if got := unsafe.Sizeof(ByteBlob{}); got != 16 {
		t.Fatalf("ByteBlob size = %d, want 16", got)
	}
	if FWP_V4_ADDR_MASK != 0x100 {
		t.Fatalf("FWP_V4_ADDR_MASK = 0x%x, want 0x100", FWP_V4_ADDR_MASK)
	}
	if got := unsafe.Sizeof(V4AddrAndMask{}); got != 8 {
		t.Fatalf("V4AddrAndMask size = %d, want 8", got)
	}
	if got := v4ToHostUint32(netip.MustParseAddr("192.168.100.2")); got != 0xC0A86402 {
		t.Fatalf("v4ToHostUint32(192.168.100.2) = 0x%08x, want 0xC0A86402", got)
	}
}

func TestDeterministicShadowGUIDNoCollision(t *testing.T) {
	a := deterministicShadowGUID("block:192.168.100.2")
	b := deterministicShadowGUID("dhcp:192.168.100.2")
	c := deterministicShadowGUID("app:192.168.100.2:c:\\program files\\flyfrogllc\\happ\\happd.exe")
	d := deterministicShadowGUID("lan:192.168.100.2:192.168.0.0/16")
	if a == b || a == c || a == d || b == c || b == d || c == d {
		t.Fatalf("shadow GUID collision: %v %v %v %v", a, b, c, d)
	}
}
