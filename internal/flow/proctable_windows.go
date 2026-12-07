//go:build windows

package flow

import (
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"aegis/internal/proto"
	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	afInet              = 2
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

func ipFromDWORD(d uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(d), byte(d >> 8), byte(d >> 16), byte(d >> 24)})
}

func portFromDWORD(d uint32) uint16 {
	return (uint16(d&0xFF) << 8) | uint16((d>>8)&0xFF)
}

// RefreshFromOS snapshots active IPv4 TCP and UDP socket owner PIDs from iphlpapi.dll
// so pre-existing sockets and H_FLOW races still resolve their owning PID cleanly.
func (pt *ProcessTable) RefreshFromOS() {
	tcpRows := queryTCPOwnerTable()
	udpRows := queryUDPOwnerTable()

	pt.mu.Lock()
	pt.lastRefresh = time.Now()
	if pt.byKey == nil {
		pt.byKey = make(map[Tuple]uint32)
	}
	if pt.udpByPort == nil {
		pt.udpByPort = make(map[uint16]uint32)
	}
	for _, r := range tcpRows {
		if r.OwningPid == 0 {
			continue
		}
		t := Tuple{
			Proto:   proto.ProtoTCP,
			SrcIP:   ipFromDWORD(r.LocalAddr),
			DstIP:   ipFromDWORD(r.RemoteAddr),
			SrcPort: portFromDWORD(r.LocalPort),
			DstPort: portFromDWORD(r.RemotePort),
		}
		pt.byKey[t] = r.OwningPid
	}
	clear(pt.udpByPort)
	for _, r := range udpRows {
		if r.OwningPid == 0 {
			continue
		}
		p := portFromDWORD(r.LocalPort)
		if p != 0 {
			pt.udpByPort[p] = r.OwningPid
		}
	}
	pt.mu.Unlock()
}

// LookupOrRefresh looks up the owning PID for a 5-tuple (or UDP source port),
// refreshing from Windows' socket tables at most every 250ms on cache misses.
func (pt *ProcessTable) LookupOrRefresh(t Tuple) uint32 {
	if pid, needRefresh := pt.lookupCached(t); pid != 0 || !needRefresh {
		return pid
	}
	pt.RefreshFromOS()
	pid, _ := pt.lookupCached(t)
	return pid
}

func (pt *ProcessTable) lookupCached(t Tuple) (uint32, bool) {
	pt.mu.RLock()
	pid := pt.byKey[t]
	if pid == 0 && t.Proto == proto.ProtoUDP && pt.udpByPort != nil {
		pid = pt.udpByPort[t.SrcPort]
	}
	needRefresh := time.Since(pt.lastRefresh) >= 250*time.Millisecond
	pt.mu.RUnlock()
	return pid, needRefresh
}

func queryTCPOwnerTable() []mibTCPRowOwnerPID {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
		return nil
	}
	buf := make([]byte, size+256)
	sz := uint32(len(buf))
	r2, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)), 0, afInet, tcpTableOwnerPIDAll, 0)
	runtime.KeepAlive(buf)
	if r2 != 0 || sz < 4 {
		return nil
	}
	cnt := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	if cnt <= 0 || 4+cnt*rowSize > len(buf) {
		return nil
	}
	out := make([]mibTCPRowOwnerPID, cnt)
	for i := 0; i < cnt; i++ {
		out[i] = *(*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
	}
	return out
}

func queryUDPOwnerTable() []mibUDPRowOwnerPID {
	var size uint32
	r1, _, _ := procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPID, 0)
	if r1 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) || size < 4 {
		return nil
	}
	buf := make([]byte, size+256)
	sz := uint32(len(buf))
	r2, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)), 0, afInet, udpTableOwnerPID, 0)
	runtime.KeepAlive(buf)
	if r2 != 0 || sz < 4 {
		return nil
	}
	cnt := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibUDPRowOwnerPID{}))
	if cnt <= 0 || 4+cnt*rowSize > len(buf) {
		return nil
	}
	out := make([]mibUDPRowOwnerPID, cnt)
	for i := 0; i < cnt; i++ {
		out[i] = *(*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
	}
	return out
}
