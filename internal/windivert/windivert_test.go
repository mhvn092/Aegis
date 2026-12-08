package windivert

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

func TestBuildNetworkFilterAndCompile(t *testing.T) {
	if got := BuildNetworkFilter(nil); got != NetworkFilter {
		t.Fatalf("BuildNetworkFilter(nil) = %q, want NetworkFilter", got)
	}
	single := BuildNetworkFilter([]uint32{57})
	if !strings.HasPrefix(single, "outbound and (loopback or ifIdx == 57) and ") {
		t.Fatalf("BuildNetworkFilter([57]) unexpected prefix: %s", single)
	}
	multi := BuildNetworkFilter([]uint32{61, 57, 57, 0})
	if !strings.HasPrefix(multi, "outbound and (loopback or ifIdx == 57 or ifIdx == 61) and ") {
		t.Fatalf("BuildNetworkFilter([61,57,57,0]) unexpected prefix: %s", multi)
	}

	wdDir := filepath.Join("..", "..", "third_party", "windivert")
	if _, err := os.Stat(filepath.Join(wdDir, "WinDivert.dll")); err != nil {
		t.Skip("WinDivert.dll not present in third_party/windivert")
	}
	if err := LoadDLL(wdDir); err != nil {
		t.Fatalf("LoadDLL failed: %v", err)
	}
	for name, expr := range map[string]string{
		"NetworkFilter": NetworkFilter,
		"single":        single,
		"multi":         multi,
	} {
		if err := CompileFilter(expr, LayerNetwork); err != nil {
			t.Fatalf("%s failed WinDivertHelperCompileFilter: %v", name, err)
		}
	}
	if err := CompileFilter(FlowFilter, LayerFlow); err != nil {
		t.Fatalf("FlowFilter failed WinDivertHelperCompileFilter: %v", err)
	}
}

func TestEvaluateTunnelTopology(t *testing.T) {
	dwordZero := uint32(0)
	dword128 := ipv4ToDWORD(128, 0, 0, 0)
	ethIP := netip.MustParseAddr("192.168.100.2")
	wifiIP := netip.MustParseAddr("192.168.1.50")
	tunIP := netip.MustParseAddr("10.6.7.1")
	mac := []byte{0x08, 0xbf, 0xb8, 0x3e, 0xfc, 0x0d}
	wifiMAC := []byte{0x1c, 0x61, 0xb4, 0x63, 0xe9, 0x14}

	// (a) Plain Ethernet only -> Key() == "all"
	topoA := evaluateTunnelTopology(
		12, 12,
		[]ipForwardRoute{{Dest: dwordZero, Mask: dwordZero, IfIndex: 12, Metric1: 25}},
		[]ifaceInfo{{Index: 12, Name: "Ethernet", Up: true, HardwareAddr: mac, IPv4s: []netip.Addr{ethIP}}},
	)
	if topoA.Key() != "all" {
		t.Fatalf("(a) plain Ethernet: got Key=%q, want all", topoA.Key())
	}

	// (b) Happ /1 + /0 TUN shadowing Ethernet -> ActiveTunIfIdxs=[57], ShadowedIPv4s=[192.168.100.2]
	topoB := evaluateTunnelTopology(
		57, 57,
		[]ipForwardRoute{
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 12, Metric1: 25},
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 57, Metric1: 0},
			{Dest: dwordZero, Mask: dword128, IfIndex: 57, Metric1: 256},
			{Dest: dword128, Mask: dword128, IfIndex: 57, Metric1: 256},
		},
		[]ifaceInfo{
			{Index: 12, Name: "Ethernet", Up: true, HardwareAddr: mac, IPv4s: []netip.Addr{ethIP}},
			{Index: 57, Name: "happ-default-tun", Up: true, HardwareAddr: nil, IPv4s: []netip.Addr{tunIP}},
		},
	)
	if !reflect.DeepEqual(topoB.ActiveTunIfIdxs, []uint32{57}) || !reflect.DeepEqual(topoB.ShadowedIPv4s, []netip.Addr{ethIP}) {
		t.Fatalf("(b) Happ topology mismatch: got %+v", topoB)
	}

	// (c) WireGuard /0 virtual (empty MAC) shadowing Ethernet -> scoped
	topoC := evaluateTunnelTopology(
		42, 42,
		[]ipForwardRoute{
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 12, Metric1: 25},
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 42, Metric1: 0},
		},
		[]ifaceInfo{
			{Index: 12, Name: "Ethernet", Up: true, HardwareAddr: mac, IPv4s: []netip.Addr{ethIP}},
			{Index: 42, Name: "WireGuard Tunnel", Up: true, HardwareAddr: nil, IPv4s: []netip.Addr{tunIP}},
		},
	)
	if !reflect.DeepEqual(topoC.ActiveTunIfIdxs, []uint32{42}) || !reflect.DeepEqual(topoC.ShadowedIPv4s, []netip.Addr{ethIP}) {
		t.Fatalf("(c) WireGuard topology mismatch: got %+v", topoC)
	}

	// (d) Physical Ethernet + Wi-Fi both with MACs and no /1 -> Key() == "all"
	topoD := evaluateTunnelTopology(
		12, 12,
		[]ipForwardRoute{
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 12, Metric1: 25},
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 19, Metric1: 55},
		},
		[]ifaceInfo{
			{Index: 12, Name: "Ethernet", Up: true, HardwareAddr: mac, IPv4s: []netip.Addr{ethIP}},
			{Index: 19, Name: "Wi-Fi", Up: true, HardwareAddr: wifiMAC, IPv4s: []netip.Addr{wifiIP}},
		},
	)
	if topoD.Key() != "all" {
		t.Fatalf("(d) Ethernet+Wi-Fi: got Key=%q, want all (%+v)", topoD.Key(), topoD)
	}

	// (e) Disconnected TAP persistent route ignored (Ethernet stays "all")
	topoE := evaluateTunnelTopology(
		12, 12,
		[]ipForwardRoute{
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 10, Metric1: 1},
			{Dest: dwordZero, Mask: dwordZero, IfIndex: 12, Metric1: 25},
		},
		[]ifaceInfo{
			{Index: 10, Name: "Ethernet 3", Up: false, HardwareAddr: mac, IPv4s: []netip.Addr{netip.MustParseAddr("10.10.0.2")}},
			{Index: 12, Name: "Ethernet", Up: true, HardwareAddr: mac, IPv4s: []netip.Addr{ethIP}},
		},
	)
	if topoE.Key() != "all" {
		t.Fatalf("(e) Disconnected TAP ignored: got Key=%q, want all (%+v)", topoE.Key(), topoE)
	}
}

func TestDetectTunnelTopologyLive(t *testing.T) {
	if sz := unsafe.Sizeof(mibIPForwardRow{}); sz != 56 {
		t.Fatalf("mibIPForwardRow size = %d, want 56", sz)
	}
	topo := DetectTunnelTopology()
	expr := BuildNetworkFilter(topo.ActiveTunIfIdxs)

	// On this host, if happ-default-tun is currently UP, verify live detection caught it.
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			if (ifc.Flags&net.FlagUp) != 0 && strings.EqualFold(ifc.Name, "happ-default-tun") {
				found := false
				for _, idx := range topo.ActiveTunIfIdxs {
					if idx == uint32(ifc.Index) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("happ-default-tun (ifIdx=%d) is Up, but DetectTunnelTopology() returned %+v", ifc.Index, topo)
				}
			}
		}
	}

	wdDir := filepath.Join("..", "..", "third_party", "windivert")
	if _, err := os.Stat(filepath.Join(wdDir, "WinDivert.dll")); err == nil {
		if err := LoadDLL(wdDir); err != nil {
			t.Fatalf("LoadDLL failed: %v", err)
		}
		if err := CompileFilter(expr, LayerNetwork); err != nil {
			t.Fatalf("live BuildNetworkFilter failed WinDivertHelperCompileFilter: %v", err)
		}
	}
	t.Logf("Live TunnelTopology Key=%s (ActiveTunIfIdxs=%v ShadowedIfIdxs=%v ShadowedIPv4s=%v)",
		topo.Key(), topo.ActiveTunIfIdxs, topo.ShadowedIfIdxs, topo.ShadowedIPv4s)
}
