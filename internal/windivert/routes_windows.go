//go:build windows

package windivert

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = iphlpapi.NewProc("GetIpForwardTable")
	procGetBestRoute      = iphlpapi.NewProc("GetBestRoute")
)

// mibIPForwardRow matches Windows SDK MIB_IPFORWARDROW (exact size = 56 bytes).
type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

type ipForwardRoute struct {
	Dest    uint32
	Mask    uint32
	IfIndex uint32
	Metric1 uint32
}

type ifaceInfo struct {
	Index        uint32
	Name         string
	Up           bool
	Loopback     bool
	HardwareAddr []byte
	IPv4s        []netip.Addr
}

// TunnelTopology describes active TUN/VPN interfaces currently shadowing other UP NICs.
type TunnelTopology struct {
	ActiveTunIfIdxs []uint32
	ShadowedIfIdxs  []uint32
	ShadowedIPv4s   []netip.Addr
}

// Key returns a deterministic key representing the active TUN scoping state,
// or "all" when all interfaces should be diverted normally.
func (t TunnelTopology) Key() string {
	if len(t.ActiveTunIfIdxs) == 0 || len(t.ShadowedIPv4s) == 0 {
		return "all"
	}
	tuns := make([]string, len(t.ActiveTunIfIdxs))
	for i, idx := range t.ActiveTunIfIdxs {
		tuns[i] = fmt.Sprintf("%d", idx)
	}
	ips := make([]string, len(t.ShadowedIPv4s))
	for i, ip := range t.ShadowedIPv4s {
		ips[i] = ip.String()
	}
	return "tun:" + strings.Join(tuns, ",") + "|shadow:" + strings.Join(ips, ",")
}

func ipv4ToDWORD(a, b, c, d byte) uint32 {
	return uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24
}

func queryBestRouteIfIndex(dstAddr uint32) uint32 {
	var row mibIPForwardRow
	r1, _, _ := procGetBestRoute.Call(uintptr(dstAddr), 0, uintptr(unsafe.Pointer(&row)))
	runtime.KeepAlive(&row)
	if r1 != 0 {
		return 0
	}
	return row.ForwardIfIndex
}

func queryIPForwardRoutes() []ipForwardRoute {
	var size uint32
	r1, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if (r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r1 != 0) || size < 4 {
		return nil
	}
	buf := make([]byte, size+256)
	sz := uint32(len(buf))
	r2, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)), 0)
	runtime.KeepAlive(buf)
	if r2 != 0 || sz < 4 {
		return nil
	}
	cnt := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibIPForwardRow{}))
	if cnt <= 0 || 4+cnt*rowSize > len(buf) {
		return nil
	}
	out := make([]ipForwardRoute, cnt)
	for i := 0; i < cnt; i++ {
		row := *(*mibIPForwardRow)(unsafe.Pointer(&buf[4+i*rowSize]))
		out[i] = ipForwardRoute{
			Dest:    row.ForwardDest,
			Mask:    row.ForwardMask,
			IfIndex: row.ForwardIfIndex,
			Metric1: row.ForwardMetric1,
		}
	}
	return out
}

func queryUpInterfaces() []ifaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceInfo
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || ifc.Index <= 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var v4s []netip.Addr
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if ok && !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsLinkLocalUnicast() {
				v4s = append(v4s, addr.Unmap())
			}
		}
		out = append(out, ifaceInfo{
			Index:        uint32(ifc.Index),
			Name:         ifc.Name,
			Up:           true,
			Loopback:     false,
			HardwareAddr: ifc.HardwareAddr,
			IPv4s:        v4s,
		})
	}
	return out
}

// DetectTunnelTopology inspects the Windows IPv4 routing table and active interfaces to determine
// whether a VPN/TUN interface is currently shadowing another UP interface's default route.
func DetectTunnelTopology() TunnelTopology {
	bestLow := queryBestRouteIfIndex(ipv4ToDWORD(1, 1, 1, 1))
	bestHigh := queryBestRouteIfIndex(ipv4ToDWORD(198, 51, 100, 1))
	routes := queryIPForwardRoutes()
	ifaces := queryUpInterfaces()
	return evaluateTunnelTopology(bestLow, bestHigh, routes, ifaces)
}

func looksLikeTunnelInterface(info ifaceInfo) bool {
	if len(info.HardwareAddr) == 0 {
		return true
	}
	low := strings.ToLower(info.Name)
	for _, kw := range []string{
		"tun", "tap", "wg", "wireguard", "wintun", "happ", "sing",
		"vpn", "tailscale", "clash", "mihomo", "hiddify", "nekobox",
		"v2ray", "xray", "sockstunnel",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func evaluateTunnelTopology(bestLow, bestHigh uint32, routes []ipForwardRoute, ifaces []ifaceInfo) TunnelTopology {
	ifaceMap := make(map[uint32]ifaceInfo, len(ifaces))
	for _, ifc := range ifaces {
		if !ifc.Up || ifc.Loopback {
			continue
		}
		ifaceMap[ifc.Index] = ifc
	}

	winningSet := make(map[uint32]bool)
	var winningIfs []uint32
	for _, candidate := range []uint32{bestLow, bestHigh} {
		if candidate == 0 || winningSet[candidate] {
			continue
		}
		if _, ok := ifaceMap[candidate]; ok {
			winningSet[candidate] = true
			winningIfs = append(winningIfs, candidate)
		}
	}
	if len(winningIfs) == 0 {
		return TunnelTopology{}
	}

	splitDestHigh := ipv4ToDWORD(128, 0, 0, 0)
	splitMaskHalf := ipv4ToDWORD(128, 0, 0, 0)

	hasSplitDefaultRoute := false
	shadowedSet := make(map[uint32]bool)
	for _, r := range routes {
		if winningSet[r.IfIndex] && ((r.Dest == 0 && r.Mask == splitMaskHalf) || (r.Dest == splitDestHigh && r.Mask == splitMaskHalf)) {
			hasSplitDefaultRoute = true
		}
		if r.Dest == 0 && r.Mask == 0 && !winningSet[r.IfIndex] {
			if _, ok := ifaceMap[r.IfIndex]; ok {
				shadowedSet[r.IfIndex] = true
			}
		}
	}

	if len(shadowedSet) == 0 {
		return TunnelTopology{}
	}

	winningLooksVirtual := false
	for _, idx := range winningIfs {
		if looksLikeTunnelInterface(ifaceMap[idx]) {
			winningLooksVirtual = true
			break
		}
	}
	if !hasSplitDefaultRoute && !winningLooksVirtual {
		return TunnelTopology{}
	}

	var shadowedIfs []uint32
	ipSeen := make(map[netip.Addr]bool)
	var shadowedIPs []netip.Addr
	for idx := range shadowedSet {
		ifc := ifaceMap[idx]
		if len(ifc.IPv4s) == 0 {
			continue
		}
		shadowedIfs = append(shadowedIfs, idx)
		for _, ip := range ifc.IPv4s {
			if !ipSeen[ip] {
				ipSeen[ip] = true
				shadowedIPs = append(shadowedIPs, ip)
			}
		}
	}
	if len(shadowedIPs) == 0 {
		return TunnelTopology{}
	}

	slices.Sort(winningIfs)
	slices.Sort(shadowedIfs)
	slices.SortFunc(shadowedIPs, func(a, b netip.Addr) int {
		return a.Compare(b)
	})

	return TunnelTopology{
		ActiveTunIfIdxs: winningIfs,
		ShadowedIfIdxs:  shadowedIfs,
		ShadowedIPv4s:   shadowedIPs,
	}
}

// BuildNetworkFilter constructs the LayerNetwork WinDivert filter. When active TUN default-route
// interface indices are provided, capture is scoped to loopback and those TUN interfaces so outer
// VPN underlay traffic bound via IP_UNICAST_IF to physical NICs is never re-routed through WinDivertSend.
func BuildNetworkFilter(activeIfIdxs []uint32) string {
	if len(activeIfIdxs) == 0 {
		return NetworkFilter
	}
	seen := make(map[uint32]bool, len(activeIfIdxs))
	uniq := make([]uint32, 0, len(activeIfIdxs))
	for _, idx := range activeIfIdxs {
		if idx == 0 || seen[idx] {
			continue
		}
		seen[idx] = true
		uniq = append(uniq, idx)
	}
	if len(uniq) == 0 {
		return NetworkFilter
	}
	slices.Sort(uniq)
	parts := make([]string, 0, 1+len(uniq))
	parts = append(parts, "loopback")
	for _, idx := range uniq {
		parts = append(parts, fmt.Sprintf("ifIdx == %d", idx))
	}
	scope := "(" + strings.Join(parts, " or ") + ")"
	const prefix = "outbound and "
	if strings.HasPrefix(NetworkFilter, prefix) {
		return prefix + scope + " and " + strings.TrimPrefix(NetworkFilter, prefix)
	}
	return NetworkFilter + " and " + scope
}
