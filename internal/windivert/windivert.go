package windivert

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type Layer uint32

const (
	LayerNetwork        Layer = 0
	LayerNetworkForward Layer = 1
	LayerFlow           Layer = 2
	LayerSocket         Layer = 3
	LayerReflect        Layer = 4
)

type Event uint8

const (
	EventNetworkPacket     Event = 0
	EventFlowEstablished   Event = 1
	EventFlowDeleted       Event = 2
	EventSocketBind        Event = 3
	EventSocketConnect     Event = 4
	EventSocketListen      Event = 5
	EventSocketAccept      Event = 6
	EventSocketClose       Event = 7
	EventReflectOpen       Event = 8
	EventReflectClose      Event = 9
)

const (
	FlagSniff    uint64 = 0x0001
	FlagDrop     uint64 = 0x0002
	FlagRecvOnly uint64 = 0x0004
	FlagSendOnly uint64 = 0x0008
	FlagNoInstall uint64 = 0x0010

	// PriorityLowest ensures AEGIS sees the final bytes after GoodbyeDPI / zapret (§3.2).
	PriorityLowest int16 = -30000

	BatchMax = 64
)

// Filter expressions per SPEC §3.2 and §8.3.
// Excludes Sentinel exempt probe ports 49990-49999 without using invalid `not (...)` grouping.
const (
	NetworkFilter = "outbound and ((tcp and (tcp.PayloadLength > 0 or tcp.DstPort == 53) and (tcp.SrcPort < 49990 or tcp.SrcPort > 49999)) or (udp and (udp.SrcPort < 49990 or udp.SrcPort > 49999) and (udp.DstPort == 53 or udp.DstPort == 443 or (udp.PayloadLength > 0 and udp.Payload[0] >= 0xC0))))"
	FlowFilter    = "true"
)

// Address matches WinDivert 2.2 x64 WINDIVERT_ADDRESS (exact size = 80 bytes).
type Address struct {
	Timestamp int64
	Flags1    uint32
	Reserved2 uint32
	Union     [64]byte
}

func (a *Address) Layer() Layer {
	return Layer(a.Flags1 & 0xFF)
}

func (a *Address) Event() Event {
	return Event((a.Flags1 >> 8) & 0xFF)
}

func (a *Address) Outbound() bool {
	return (a.Flags1 & (1 << 17)) != 0
}

func (a *Address) Loopback() bool {
	return (a.Flags1 & (1 << 18)) != 0
}

func (a *Address) IPv6() bool {
	return (a.Flags1 & (1 << 20)) != 0
}

func (a *Address) SetInboundReply(loopback, ipv6 bool) {
	// Set IPChecksum/TCPChecksum/UDPChecksum recalc bits (21,22,23).
	// WinDivert 2.2 treats all loopback packets as outbound-only (Outbound=1, Loopback=1);
	// non-loopback replies inject Inbound (Outbound=0, Loopback=0).
	a.Flags1 |= (1 << 21) | (1 << 22) | (1 << 23)
	if loopback {
		a.Flags1 |= (1 << 17) | (1 << 18)
	} else {
		a.Flags1 &^= (1 << 17) | (1 << 18)
	}
	if ipv6 {
		a.Flags1 |= (1 << 20)
	} else {
		a.Flags1 &^= (1 << 20)
	}
}

// FlowData decodes WINDIVERT_DATA_FLOW from Address.Union.
type FlowData struct {
	EndpointId       uint64
	ParentEndpointId uint64
	ProcessId        uint32
	LocalAddr        [16]byte
	RemoteAddr       [16]byte
	LocalPort        uint16
	RemotePort       uint16
	Protocol         uint8
}

func (a *Address) Flow() FlowData {
	u := &a.Union
	var fd FlowData
	fd.EndpointId = *(*uint64)(unsafe.Pointer(&u[0]))
	fd.ParentEndpointId = *(*uint64)(unsafe.Pointer(&u[8]))
	fd.ProcessId = *(*uint32)(unsafe.Pointer(&u[16]))
	copy(fd.LocalAddr[:], u[20:36])
	copy(fd.RemoteAddr[:], u[36:52])
	fd.LocalPort = *(*uint16)(unsafe.Pointer(&u[52]))
	fd.RemotePort = *(*uint16)(unsafe.Pointer(&u[54]))
	fd.Protocol = u[56]
	return fd
}

// FlowAddrs converts WinDivert 2.2 WINDIVERT_DATA_FLOW host-ordered addresses
// (little-endian uint32[4] in windivert_get_ipv4_addr / windivert_get_ipv6_addr)
// into network-ordered netip.Addr values.
func FlowAddrs(fd FlowData, isIPv6 bool) (srcIP, dstIP netip.Addr) {
	if isIPv6 {
		var s16, d16 [16]byte
		for i := 0; i < 16; i++ {
			s16[i] = fd.LocalAddr[15-i]
			d16[i] = fd.RemoteAddr[15-i]
		}
		return netip.AddrFrom16(s16), netip.AddrFrom16(d16)
	}
	s4 := [4]byte{fd.LocalAddr[3], fd.LocalAddr[2], fd.LocalAddr[1], fd.LocalAddr[0]}
	d4 := [4]byte{fd.RemoteAddr[3], fd.RemoteAddr[2], fd.RemoteAddr[1], fd.RemoteAddr[0]}
	return netip.AddrFrom4(s4), netip.AddrFrom4(d4)
}

var (
	dllMu            sync.Mutex
	dll              *windows.DLL
	procOpen         *windows.Proc
	procRecv         *windows.Proc
	procRecvEx       *windows.Proc
	procSend         *windows.Proc
	procSendEx       *windows.Proc
	procClose         *windows.Proc
	procCalcChecksum  *windows.Proc
	procCompileFilter *windows.Proc
)

// LoadDLL loads WinDivert.dll from dir (or system search path if dir is empty).
func LoadDLL(dir string) error {
	dllMu.Lock()
	defer dllMu.Unlock()
	if dll != nil {
		return nil
	}
	target := "WinDivert.dll"
	if dir != "" {
		target = filepath.Join(dir, "WinDivert.dll")
	}
	d, err := windows.LoadDLL(target)
	if err != nil {
		return fmt.Errorf("load %s: %w", target, err)
	}
	loadProc := func(name string) (*windows.Proc, error) {
		p, err := d.FindProc(name)
		if err != nil {
			return nil, fmt.Errorf("find %s: %w", name, err)
		}
		return p, nil
	}
	var err2 error
	if procOpen, err2 = loadProc("WinDivertOpen"); err2 != nil {
		return err2
	}
	if procRecv, err2 = loadProc("WinDivertRecv"); err2 != nil {
		return err2
	}
	if procRecvEx, err2 = loadProc("WinDivertRecvEx"); err2 != nil {
		return err2
	}
	if procSend, err2 = loadProc("WinDivertSend"); err2 != nil {
		return err2
	}
	if procSendEx, err2 = loadProc("WinDivertSendEx"); err2 != nil {
		return err2
	}
	if procClose, err2 = loadProc("WinDivertClose"); err2 != nil {
		return err2
	}
	if procCalcChecksum, err2 = loadProc("WinDivertHelperCalcChecksums"); err2 != nil {
		return err2
	}
	if procCompileFilter, err2 = loadProc("WinDivertHelperCompileFilter"); err2 != nil {
		return err2
	}
	dll = d
	return nil
}

// CompileFilter validates a WinDivert filter expression using WinDivertHelperCompileFilter.
func CompileFilter(filter string, layer Layer) error {
	if dll == nil {
		if err := LoadDLL(""); err != nil {
			return err
		}
	}
	fb, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return err
	}
	var errStr uintptr
	var errPos uint32
	r1, _, _ := procCompileFilter.Call(
		uintptr(unsafe.Pointer(fb)),
		uintptr(layer),
		0,
		0,
		uintptr(unsafe.Pointer(&errStr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	if r1 == 0 {
		msg := "filter parse error"
		if errStr != 0 {
			msg = windows.BytePtrToString((*byte)(unsafe.Pointer(errStr)))
		}
		return fmt.Errorf("%s at pos %d", msg, errPos)
	}
	return nil
}

type Handle struct {
	h windows.Handle
}

func Open(filter string, layer Layer, priority int16, flags uint64) (*Handle, error) {
	if dll == nil {
		if err := LoadDLL(""); err != nil {
			return nil, err
		}
	}
	fb, err := syscall.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	r1, _, lastErr := procOpen.Call(
		uintptr(unsafe.Pointer(fb)),
		uintptr(layer),
		uintptr(int32(priority)),
		uintptr(flags),
	)
	if r1 == 0 || r1 == uintptr(windows.InvalidHandle) {
		return nil, fmt.Errorf("WinDivertOpen(%q): %w", filter, lastErr)
	}
	return &Handle{h: windows.Handle(r1)}, nil
}

func (h *Handle) Close() error {
	if h == nil || h.h == 0 || h.h == windows.InvalidHandle {
		return nil
	}
	r1, _, lastErr := procClose.Call(uintptr(h.h))
	h.h = windows.InvalidHandle
	if r1 == 0 {
		return lastErr
	}
	return nil
}

func (h *Handle) Recv(packet []byte, addr *Address) (int, error) {
	if h == nil || h.h == windows.InvalidHandle {
		return 0, errors.New("closed handle")
	}
	var recvLen uint32
	var pPtr uintptr
	if len(packet) > 0 {
		pPtr = uintptr(unsafe.Pointer(&packet[0]))
	}
	r1, _, lastErr := procRecv.Call(
		uintptr(h.h),
		pPtr,
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	runtime.KeepAlive(packet)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(recvLen), nil
}

// RecvEx receives a batch of packets into buf (up to BatchMax addresses).
func (h *Handle) RecvEx(buf []byte, addrs []Address) (bytesRead int, addrCount int, err error) {
	if h == nil || h.h == windows.InvalidHandle {
		return 0, 0, errors.New("closed handle")
	}
	var recvLen uint32
	addrLen := uint32(len(addrs) * int(unsafe.Sizeof(Address{})))
	r1, _, lastErr := procRecvEx.Call(
		uintptr(h.h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&recvLen)),
		0,
		uintptr(unsafe.Pointer(&addrs[0])),
		uintptr(unsafe.Pointer(&addrLen)),
		0,
	)
	if r1 == 0 {
		return 0, 0, lastErr
	}
	cnt := int(addrLen) / int(unsafe.Sizeof(Address{}))
	return int(recvLen), cnt, nil
}

func (h *Handle) Send(packet []byte, addr *Address) (int, error) {
	if h == nil || h.h == windows.InvalidHandle {
		return 0, errors.New("closed handle")
	}
	var sendLen uint32
	r1, _, lastErr := procSend.Call(
		uintptr(h.h),
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(addr)),
	)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(sendLen), nil
}

func (h *Handle) SendEx(buf []byte, addrs []Address) (int, error) {
	if h == nil || h.h == windows.InvalidHandle {
		return 0, errors.New("closed handle")
	}
	var sendLen uint32
	addrLen := uint32(len(addrs) * int(unsafe.Sizeof(Address{})))
	r1, _, lastErr := procSendEx.Call(
		uintptr(h.h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&sendLen)),
		0,
		uintptr(unsafe.Pointer(&addrs[0])),
		uintptr(addrLen),
		0,
	)
	if r1 == 0 {
		return 0, lastErr
	}
	return int(sendLen), nil
}

func CalcChecksums(packet []byte, addr *Address, flags uint64) bool {
	if procCalcChecksum == nil || len(packet) == 0 {
		return false
	}
	r1, _, _ := procCalcChecksum.Call(
		uintptr(unsafe.Pointer(&packet[0])),
		uintptr(len(packet)),
		uintptr(unsafe.Pointer(addr)),
		uintptr(flags),
	)
	return r1 != 0
}
