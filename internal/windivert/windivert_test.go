package windivert

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"
)

func TestAddressStructSize(t *testing.T) {
	if sz := unsafe.Sizeof(Address{}); sz != 80 {
		t.Fatalf("WinDivert 2.2 x64 WINDIVERT_ADDRESS size must be 80 bytes, got %d", sz)
	}
	var a Address
	a.Flags1 = uint32(LayerNetwork) | (uint32(EventNetworkPacket) << 8) | (1 << 17) | (1 << 18)
	if a.Layer() != LayerNetwork || a.Event() != EventNetworkPacket || !a.Outbound() || !a.Loopback() {
		t.Fatalf("bitfield decode mismatch: %+v", a)
	}
	a.SetInboundReply(false, false)
	if a.Outbound() || a.Loopback() || a.IPv6() {
		t.Fatalf("SetInboundReply(false, false) mismatch: %x", a.Flags1)
	}
	a.SetInboundReply(true, false)
	if !a.Outbound() || !a.Loopback() || a.IPv6() {
		t.Fatalf("SetInboundReply(true, false) mismatch (loopback requires Outbound=1 in WinDivert 2.2): %x", a.Flags1)
	}
}

func TestFlowAddrsHostToNetworkOrder(t *testing.T) {
	// WinDivert kernel driver stores IPv4 127.0.0.1 (0x7f000001) as host uint32 LE: {0x01, 0x00, 0x00, 0x7f}
	fd := FlowData{
		LocalAddr:  [16]byte{0x01, 0x00, 0x00, 0x7f, 0xff, 0xff, 0x00, 0x00},
		RemoteAddr: [16]byte{0x08, 0x08, 0x08, 0x08, 0xff, 0xff, 0x00, 0x00},
	}
	src, dst := FlowAddrs(fd, false)
	if src.String() != "127.0.0.1" || dst.String() != "8.8.8.8" {
		t.Fatalf("FlowAddrs IPv4 mismatch: src=%s dst=%s", src, dst)
	}

	// IPv6 ::1 is stored reversed across 16 bytes -> byte[0] == 1, bytes[1..15] == 0
	fd6 := FlowData{
		LocalAddr:  [16]byte{0x01},
		RemoteAddr: [16]byte{0x88, 0x88, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0x48, 0x01, 0x20},
	}
	s6, d6 := FlowAddrs(fd6, true)
	if s6.String() != "::1" || d6.String() != "2001:4860::8888" {
		t.Fatalf("FlowAddrs IPv6 mismatch: src=%s dst=%s", s6, d6)
	}
}

func TestCompileRealWinDivertFilters(t *testing.T) {
	wdDir := filepath.Join("..", "..", "third_party", "windivert")
	if _, err := os.Stat(filepath.Join(wdDir, "WinDivert.dll")); err != nil {
		t.Skip("WinDivert.dll not present in third_party/windivert")
	}
	if err := LoadDLL(wdDir); err != nil {
		t.Fatalf("LoadDLL failed: %v", err)
	}
	if err := CompileFilter(NetworkFilter, LayerNetwork); err != nil {
		t.Fatalf("NetworkFilter failed WinDivertHelperCompileFilter: %v", err)
	}
	if err := CompileFilter(FlowFilter, LayerFlow); err != nil {
		t.Fatalf("FlowFilter failed WinDivertHelperCompileFilter: %v", err)
	}
}
