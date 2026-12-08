package wfp

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exact Windows Filtering Platform (fwpuclnt.dll) GUIDs and x64 ABI structures.
// Struct sizes and field offsets verified against Windows SDK fwpmu.h on x64.

var (
	fwpuclnt                        = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0             = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0            = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0       = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0      = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0       = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0            = fwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0    = fwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0            = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0    = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0              = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterGetByKey0         = fwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmFilterDeleteById0       = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterDeleteByKey0      = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmGetAppIdFromFileName0   = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0             = fwpuclnt.NewProc("FwpmFreeMemory0")
	procFwpmFilterSubscribeChanges0 = fwpuclnt.NewProc("FwpmFilterSubscribeChanges0")
	procFwpmFilterUnsubscribe0      = fwpuclnt.NewProc("FwpmFilterUnsubscribeChanges0")
)

// AEGIS fixed GUIDs
var (
	ProviderKey = mustGUID("A1E61500-1111-4000-8000-000000000001")
	SublayerKey = mustGUID("A1E61500-1111-4000-8000-000000000002")

	FilterBlockV4Key         = mustGUID("A1E61500-2222-4000-8000-000000000001")
	FilterBlockV6Key         = mustGUID("A1E61500-2222-4000-8000-000000000002")
	FilterPermitLoopV4Key    = mustGUID("A1E61500-2222-4000-8000-000000000003")
	FilterPermitLoopV6Key    = mustGUID("A1E61500-2222-4000-8000-000000000004")
	FilterPermitDHCPV4Key    = mustGUID("A1E61500-2222-4000-8000-000000000005")
	FilterPermitDHCPV6Key    = mustGUID("A1E61500-2222-4000-8000-000000000006")
	FilterPermitProbeV4Key   = mustGUID("A1E61500-2222-4000-8000-000000000007")
	FilterPermitProbeV6Key   = mustGUID("A1E61500-2222-4000-8000-000000000008")
	FilterQUICBlockV4Key     = mustGUID("A1E61500-2222-4000-8000-000000000009")
	FilterQUICBlockV6Key     = mustGUID("A1E61500-2222-4000-8000-00000000000A")
	FilterDynamicPermitV4Key = mustGUID("A1E61500-2222-4000-8000-00000000000B")
	FilterDynamicPermitV6Key = mustGUID("A1E61500-2222-4000-8000-00000000000C")
	FilterFlowBlockV4Key       = mustGUID("A1E61500-2222-4000-8000-00000000000D")
	FilterFlowBlockV6Key       = mustGUID("A1E61500-2222-4000-8000-00000000000E")
	FilterDynamicFlowV4Key     = mustGUID("A1E61500-2222-4000-8000-00000000000F")
	FilterDynamicFlowV6Key     = mustGUID("A1E61500-2222-4000-8000-000000000010")
	FilterBlockProbePortsV4Key = mustGUID("A1E61500-2222-4000-8000-000000000011")
	FilterBlockProbePortsV6Key = mustGUID("A1E61500-2222-4000-8000-000000000012")
)

// Standard Windows WFP Layer & Condition GUIDs (from fwpmu.h / fwpstypes.h)
var (
	LayerALEAuthConnectV4    = mustGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")
	LayerALEAuthConnectV6    = mustGUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
	LayerALEFlowEstablishedV4 = mustGUID("af80470a-5596-4c13-9992-539e6fe57967")
	LayerALEFlowEstablishedV6 = mustGUID("7021d2b3-dfa4-406e-afeb-6afaf7e70efd")

	ConditionFlags           = mustGUID("632ce23b-5167-435c-86d7-e903684aa80c")
	ConditionIPProtocol      = mustGUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
	ConditionIPRemotePort    = mustGUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
	ConditionIPLocalPort     = mustGUID("0c1ba1af-5765-453f-af22-a8f791ac775b")
	ConditionIPRemoteAddress = mustGUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
	ConditionIPLocalAddress  = mustGUID("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957")
	ConditionALEAppID        = mustGUID("d78e1e87-8644-4ea5-9437-d809ecefc971")
)

const (
	RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF

	FWPM_SESSION_FLAG_DYNAMIC = 0x00000001

	FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001
	FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001
	FWPM_FILTER_FLAG_PERSISTENT   = 0x00000001

	FWP_ACTION_BLOCK  = 0x00001001
	FWP_ACTION_PERMIT = 0x00001002

	FWP_MATCH_EQUAL         = 0
	FWP_MATCH_RANGE         = 5
	FWP_MATCH_FLAGS_ALL_SET = 6

	FWP_UINT8          = 1
	FWP_UINT16         = 2
	FWP_UINT32         = 3
	FWP_BYTE_BLOB_TYPE = 12
	FWP_V4_ADDR_MASK   = 0x100
	FWP_RANGE_TYPE     = 0x102

	FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001

	FWP_E_ALREADY_EXISTS = 0x80320009
	FWP_E_FILTER_NOT_FOUND = 0x80320003
	FWP_E_SUBLAYER_NOT_FOUND = 0x80320006
	FWP_E_PROVIDER_NOT_FOUND = 0x80320005
)

type DisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type ByteBlob struct {
	Size uint32
	_    uint32
	Data *byte
}

type Session0 struct {
	SessionKey           windows.GUID
	DisplayData          DisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	_                    uint32
	Sid                  uintptr
	Username             *uint16
	KernelMode           uint32
	_                    uint32
}

type Provider0 struct {
	ProviderKey  windows.GUID
	DisplayData  DisplayData0
	Flags        uint32
	_            uint32
	ProviderData ByteBlob
	ServiceName  *uint16
}

type SubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  DisplayData0
	Flags        uint16
	_            [6]byte
	ProviderKey  *windows.GUID
	ProviderData ByteBlob
	Weight       uint16
	_            [6]byte
}

type Value0 struct {
	Type  uint32
	_     uint32
	Value uint64
}

type Range0 struct {
	ValueLow  Value0
	ValueHigh Value0
}

// V4AddrAndMask matches Windows SDK FWP_V4_ADDR_AND_MASK (host byte order, exact size = 8 bytes).
type V4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

func v4ToHostUint32(a netip.Addr) uint32 {
	v4 := a.Unmap().As4()
	return binary.BigEndian.Uint32(v4[:])
}

type FilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	_              uint32
	ConditionValue Value0
}

type Action0 struct {
	Type uint32
	Key  windows.GUID
}

type Filter0 struct {
	FilterKey           windows.GUID
	DisplayData         DisplayData0
	Flags               uint32
	_                   uint32
	ProviderKey         *windows.GUID
	ProviderData        ByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              Value0
	NumFilterConditions uint32
	_                   uint32
	FilterCondition     *FilterCondition0
	Action              Action0
	_                   uint32
	RawContext          [16]byte
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     Value0
}

type Engine struct {
	mu               sync.Mutex
	handle           windows.Handle
	dynamic          bool
	shadowFilterKeys []windows.GUID
}

func OpenEngine(name string, dynamic bool) (*Engine, error) {
	var sess Session0
	nPtr, _ := windows.UTF16PtrFromString(name)
	sess.DisplayData.Name = nPtr
	if dynamic {
		sess.Flags = FWPM_SESSION_FLAG_DYNAMIC
	}
	var h windows.Handle
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		RPC_C_AUTHN_DEFAULT,
		0,
		uintptr(unsafe.Pointer(&sess)),
		uintptr(unsafe.Pointer(&h)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed: 0x%08x", uint32(r1))
	}
	return &Engine{handle: h, dynamic: dynamic}, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == 0 {
		return nil
	}
	r1, _, _ := procFwpmEngineClose0.Call(uintptr(e.handle))
	e.handle = 0
	if r1 != 0 {
		return fmt.Errorf("FwpmEngineClose0: 0x%08x", uint32(r1))
	}
	return nil
}

func (e *Engine) EnsureGateInstalled(sentinelExePath string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == 0 {
		return fmt.Errorf("closed wfp engine")
	}

	if r1, _, _ := procFwpmTransactionBegin0.Call(uintptr(e.handle), 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0: 0x%08x", uint32(r1))
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(uintptr(e.handle))
		}
	}()

	pName, _ := windows.UTF16PtrFromString("Project AEGIS Provider")
	prov := Provider0{
		ProviderKey: ProviderKey,
		DisplayData: DisplayData0{Name: pName},
		Flags:       FWPM_PROVIDER_FLAG_PERSISTENT,
	}
	if r1, _, _ := procFwpmProviderAdd0.Call(uintptr(e.handle), uintptr(unsafe.Pointer(&prov)), 0); r1 != 0 && uint32(r1) != FWP_E_ALREADY_EXISTS {
		runtime.KeepAlive(pName)
		runtime.KeepAlive(prov)
		return fmt.Errorf("FwpmProviderAdd0: 0x%08x", uint32(r1))
	}
	runtime.KeepAlive(pName)
	runtime.KeepAlive(prov)

	slName, _ := windows.UTF16PtrFromString("AEGIS-GATE")
	sl := SubLayer0{
		SubLayerKey: SublayerKey,
		DisplayData: DisplayData0{Name: slName},
		Flags:       FWPM_SUBLAYER_FLAG_PERSISTENT,
		ProviderKey: &ProviderKey,
		Weight:      0xFF00,
	}
	if r1, _, _ := procFwpmSubLayerAdd0.Call(uintptr(e.handle), uintptr(unsafe.Pointer(&sl)), 0); r1 != 0 && uint32(r1) != FWP_E_ALREADY_EXISTS {
		runtime.KeepAlive(slName)
		runtime.KeepAlive(sl)
		return fmt.Errorf("FwpmSubLayerAdd0: 0x%08x", uint32(r1))
	}
	runtime.KeepAlive(slName)
	runtime.KeepAlive(sl)

	// 1. Weight 1: Persistent BLOCK all outbound on ALE_AUTH_CONNECT (v4 & v6)
	if err := e.addSimpleFilterLocked(FilterBlockV4Key, "AEGIS Gate Block V4", LayerALEAuthConnectV4, FWPM_FILTER_FLAG_PERSISTENT, 1, FWP_ACTION_BLOCK, nil); err != nil {
		return err
	}
	if err := e.addSimpleFilterLocked(FilterBlockV6Key, "AEGIS Gate Block V6", LayerALEAuthConnectV6, FWPM_FILTER_FLAG_PERSISTENT, 1, FWP_ACTION_BLOCK, nil); err != nil {
		return err
	}

	// 2. Weight 11: Persistent PERMIT loopback (v4 & v6) so local proxy IPC stays healthy
	// (higher than default block [1] and QUIC block [10], lower than probe port block [12]).
	loopCond := []FilterCondition0{{
		FieldKey:  ConditionFlags,
		MatchType: FWP_MATCH_FLAGS_ALL_SET,
		ConditionValue: Value0{
			Type:  FWP_UINT32,
			Value: FWP_CONDITION_FLAG_IS_LOOPBACK,
		},
	}}
	if err := e.addSimpleFilterLocked(FilterPermitLoopV4Key, "AEGIS Permit Loopback V4", LayerALEAuthConnectV4, FWPM_FILTER_FLAG_PERSISTENT, 11, FWP_ACTION_PERMIT, loopCond); err != nil {
		return err
	}
	if err := e.addSimpleFilterLocked(FilterPermitLoopV6Key, "AEGIS Permit Loopback V6", LayerALEAuthConnectV6, FWPM_FILTER_FLAG_PERSISTENT, 11, FWP_ACTION_PERMIT, loopCond); err != nil {
		return err
	}

	// 3. Weight 5: Persistent PERMIT DHCP (UDP DstPort 67 / 547)
	dhcpCond := []FilterCondition0{
		{FieldKey: ConditionIPProtocol, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT8, Value: 17}},
		{FieldKey: ConditionIPRemotePort, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT16, Value: 67}},
	}
	if err := e.addSimpleFilterLocked(FilterPermitDHCPV4Key, "AEGIS Permit DHCP V4", LayerALEAuthConnectV4, FWPM_FILTER_FLAG_PERSISTENT, 5, FWP_ACTION_PERMIT, dhcpCond); err != nil {
		return err
	}
	dhcp6Cond := []FilterCondition0{
		{FieldKey: ConditionIPProtocol, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT8, Value: 17}},
		{FieldKey: ConditionIPRemotePort, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT16, Value: 547}},
	}
	if err := e.addSimpleFilterLocked(FilterPermitDHCPV6Key, "AEGIS Permit DHCP V6", LayerALEAuthConnectV6, FWPM_FILTER_FLAG_PERSISTENT, 5, FWP_ACTION_PERMIT, dhcp6Cond); err != nil {
		return err
	}

	// 3b. Weight 12: Persistent BLOCK local probe ports 49990-49999 for all apps so no process
	// can bypass WinDivert's exclusion; weight 14 PERMIT strictly for AegisSentinel App ID (§8.3).
	probePortRange := Range0{
		ValueLow:  Value0{Type: FWP_UINT16, Value: 49990},
		ValueHigh: Value0{Type: FWP_UINT16, Value: 49999},
	}
	probeBlockCond := []FilterCondition0{
		{FieldKey: ConditionIPLocalPort, MatchType: FWP_MATCH_RANGE, ConditionValue: Value0{Type: FWP_RANGE_TYPE, Value: uint64(uintptr(unsafe.Pointer(&probePortRange)))}},
	}
	if err := e.addSimpleFilterLocked(FilterBlockProbePortsV4Key, "AEGIS Block Probe Ports V4", LayerALEAuthConnectV4, FWPM_FILTER_FLAG_PERSISTENT, 12, FWP_ACTION_BLOCK, probeBlockCond); err != nil {
		runtime.KeepAlive(&probePortRange)
		return err
	}
	if err := e.addSimpleFilterLocked(FilterBlockProbePortsV6Key, "AEGIS Block Probe Ports V6", LayerALEAuthConnectV6, FWPM_FILTER_FLAG_PERSISTENT, 12, FWP_ACTION_BLOCK, probeBlockCond); err != nil {
		runtime.KeepAlive(&probePortRange)
		return err
	}
	runtime.KeepAlive(&probePortRange)

	if sentinelExePath != "" {
		if appBlob, err := getAppIDBlob(sentinelExePath); err == nil {
			defer freeWFP(unsafe.Pointer(appBlob))
			rng := Range0{
				ValueLow:  Value0{Type: FWP_UINT16, Value: 49990},
				ValueHigh: Value0{Type: FWP_UINT16, Value: 49999},
			}
			probeCond := []FilterCondition0{
				{FieldKey: ConditionALEAppID, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_BYTE_BLOB_TYPE, Value: uint64(uintptr(unsafe.Pointer(appBlob)))}},
				{FieldKey: ConditionIPLocalPort, MatchType: FWP_MATCH_RANGE, ConditionValue: Value0{Type: FWP_RANGE_TYPE, Value: uint64(uintptr(unsafe.Pointer(&rng)))}},
			}
			_ = e.addSimpleFilterLocked(FilterPermitProbeV4Key, "AEGIS Exempt Probe V4", LayerALEAuthConnectV4, FWPM_FILTER_FLAG_PERSISTENT, 14, FWP_ACTION_PERMIT, probeCond)
			_ = e.addSimpleFilterLocked(FilterPermitProbeV6Key, "AEGIS Exempt Probe V6", LayerALEAuthConnectV6, FWPM_FILTER_FLAG_PERSISTENT, 14, FWP_ACTION_PERMIT, probeCond)
			runtime.KeepAlive(&rng)
		}
	}

	// 4. Weight 10: Persistent BLOCK QUIC (UDP/443) for untrusted apps (§3.4)
	quicCond := []FilterCondition0{
		{FieldKey: ConditionIPProtocol, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT8, Value: 17}},
		{FieldKey: ConditionIPRemotePort, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT16, Value: 443}},
	}
	if err := e.addSimpleFilterLocked(FilterQUICBlockV4Key, "AEGIS Block QUIC V4", LayerALEAuthConnectV4, FWPM_FILTER_FLAG_PERSISTENT, 10, FWP_ACTION_BLOCK, quicCond); err != nil {
		return err
	}
	if err := e.addSimpleFilterLocked(FilterQUICBlockV6Key, "AEGIS Block QUIC V6", LayerALEAuthConnectV6, FWPM_FILTER_FLAG_PERSISTENT, 10, FWP_ACTION_BLOCK, quicCond); err != nil {
		return err
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(uintptr(e.handle)); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0: 0x%08x", uint32(r1))
	}
	committed = true
	return nil
}

// InstallDynamicPermit adds the weight-6 PERMIT-ALL filter inside a FWPM_SESSION_FLAG_DYNAMIC session (§6.1).
// When the owning process dies, BFE automatically deletes this permit and the weight-1 BLOCK gate closes.
func (e *Engine) InstallDynamicPermit() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == 0 || !e.dynamic {
		return fmt.Errorf("requires open dynamic wfp engine")
	}
	if err := e.addSimpleFilterLocked(FilterDynamicPermitV4Key, "AEGIS Dynamic Permit V4", LayerALEAuthConnectV4, 0, 6, FWP_ACTION_PERMIT, nil); err != nil {
		return err
	}
	return e.addSimpleFilterLocked(FilterDynamicPermitV6Key, "AEGIS Dynamic Permit V6", LayerALEAuthConnectV6, 0, 6, FWP_ACTION_PERMIT, nil)
}

var shadowPrivateRanges = []struct {
	addr uint32
	mask uint32
	name string
}{
	{0x0A000000, 0xFF000000, "10.0.0.0/8"},
	{0xAC100000, 0xFFF00000, "172.16.0.0/12"},
	{0xC0A80000, 0xFFFF0000, "192.168.0.0/16"},
	{0xA9FE0000, 0xFFFF0000, "169.254.0.0/16"},
	{0xE0000000, 0xF0000000, "224.0.0.0/4"},
	{0xFFFFFFFF, 0xFFFFFFFF, "255.255.255.255/32"},
}

// SyncShadowedInterfaceGuard installs dynamic WFP filters preventing untrusted apps from
// bypassing an active VPN/TUN by binding directly to shadowed physical interface IPs (weight 7 BLOCK),
// while permitting LAN/link-local/multicast (weight 8), DHCP (weight 8), and verified TrustedApps (weight 9).
func (e *Engine) SyncShadowedInterfaceGuard(shadowedIPv4s []netip.Addr, trustedExePaths []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == 0 || !e.dynamic {
		return fmt.Errorf("requires open dynamic wfp engine")
	}

	var newKeys []windows.GUID
	newKeySet := make(map[windows.GUID]bool)
	recordKey := func(k windows.GUID) {
		if !newKeySet[k] {
			newKeySet[k] = true
			newKeys = append(newKeys, k)
		}
	}

	for _, rawIP := range shadowedIPv4s {
		ip := rawIP.Unmap()
		if !ip.IsValid() || !ip.Is4() {
			continue
		}
		localMask := V4AddrAndMask{
			Addr: v4ToHostUint32(ip),
			Mask: 0xFFFFFFFF,
		}

		// Install PERMITs first so LAN, DHCP, and TrustedApps never experience a drop window.
		for _, r := range shadowPrivateRanges {
			remoteMask := V4AddrAndMask{Addr: r.addr, Mask: r.mask}
			cond := []FilterCondition0{
				{
					FieldKey:       ConditionIPLocalAddress,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: Value0{Type: FWP_V4_ADDR_MASK, Value: uint64(uintptr(unsafe.Pointer(&localMask)))},
				},
				{
					FieldKey:       ConditionIPRemoteAddress,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: Value0{Type: FWP_V4_ADDR_MASK, Value: uint64(uintptr(unsafe.Pointer(&remoteMask)))},
				},
			}
			k := deterministicShadowGUID(fmt.Sprintf("lan:%s:%s", ip.String(), r.name))
			err := e.addSimpleFilterLocked(k, "AEGIS Shadow LAN Permit", LayerALEAuthConnectV4, 0, 8, FWP_ACTION_PERMIT, cond)
			runtime.KeepAlive(&localMask)
			runtime.KeepAlive(&remoteMask)
			runtime.KeepAlive(cond)
			if err != nil {
				return err
			}
			recordKey(k)
		}

		dhcpCond := []FilterCondition0{
			{
				FieldKey:       ConditionIPLocalAddress,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: Value0{Type: FWP_V4_ADDR_MASK, Value: uint64(uintptr(unsafe.Pointer(&localMask)))},
			},
			{
				FieldKey:       ConditionIPProtocol,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: Value0{Type: FWP_UINT8, Value: 17},
			},
			{
				FieldKey:       ConditionIPRemotePort,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: Value0{Type: FWP_UINT16, Value: 67},
			},
		}
		dhcpKey := deterministicShadowGUID("dhcp:" + ip.String())
		err := e.addSimpleFilterLocked(dhcpKey, "AEGIS Shadow DHCP Permit", LayerALEAuthConnectV4, 0, 8, FWP_ACTION_PERMIT, dhcpCond)
		runtime.KeepAlive(&localMask)
		runtime.KeepAlive(dhcpCond)
		if err != nil {
			return err
		}
		recordKey(dhcpKey)

		for _, exePath := range trustedExePaths {
			if strings.TrimSpace(exePath) == "" {
				continue
			}
			appBlob, err := getAppIDBlob(exePath)
			if err != nil {
				continue
			}
			appCond := []FilterCondition0{
				{
					FieldKey:       ConditionIPLocalAddress,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: Value0{Type: FWP_V4_ADDR_MASK, Value: uint64(uintptr(unsafe.Pointer(&localMask)))},
				},
				{
					FieldKey:       ConditionALEAppID,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: Value0{Type: FWP_BYTE_BLOB_TYPE, Value: uint64(uintptr(unsafe.Pointer(appBlob)))},
				},
			}
			appKey := deterministicShadowGUID(fmt.Sprintf("app:%s:%s", ip.String(), strings.ToLower(exePath)))
			addErr := e.addSimpleFilterLocked(appKey, "AEGIS Shadow Tunnel Permit", LayerALEAuthConnectV4, 0, 9, FWP_ACTION_PERMIT, appCond)
			runtime.KeepAlive(&localMask)
			runtime.KeepAlive(appCond)
			freeWFP(unsafe.Pointer(appBlob))
			if addErr != nil {
				return addErr
			}
			recordKey(appKey)
		}

		blockCond := []FilterCondition0{
			{
				FieldKey:       ConditionIPLocalAddress,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: Value0{Type: FWP_V4_ADDR_MASK, Value: uint64(uintptr(unsafe.Pointer(&localMask)))},
			},
		}
		blockKey := deterministicShadowGUID("block:" + ip.String())
		err = e.addSimpleFilterLocked(blockKey, "AEGIS Shadow Interface Block", LayerALEAuthConnectV4, 0, 7, FWP_ACTION_BLOCK, blockCond)
		runtime.KeepAlive(&localMask)
		runtime.KeepAlive(blockCond)
		if err != nil {
			return err
		}
		recordKey(blockKey)
	}

	for _, oldKey := range e.shadowFilterKeys {
		if !newKeySet[oldKey] {
			g := oldKey
			_, _, _ = procFwpmFilterDeleteByKey0.Call(uintptr(e.handle), uintptr(unsafe.Pointer(&g)))
		}
	}
	e.shadowFilterKeys = newKeys
	return nil
}

// ClearShadowedInterfaceGuard removes all dynamic shadowed-interface guard filters.
func (e *Engine) ClearShadowedInterfaceGuard() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle != 0 && e.dynamic {
		for i := len(e.shadowFilterKeys) - 1; i >= 0; i-- {
			g := e.shadowFilterKeys[i]
			_, _, _ = procFwpmFilterDeleteByKey0.Call(uintptr(e.handle), uintptr(unsafe.Pointer(&g)))
		}
	}
	e.shadowFilterKeys = nil
}

// PermitTrustedTunnelAppQUIC adds a weight-14 dynamic permit for a verified VPN/proxy executable on UDP/443 (§3.4, §3.6).
func (e *Engine) PermitTrustedTunnelAppQUIC(exePath string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == 0 || !e.dynamic {
		return fmt.Errorf("requires open dynamic wfp engine")
	}
	appBlob, err := getAppIDBlob(exePath)
	if err != nil {
		return err
	}
	defer freeWFP(unsafe.Pointer(appBlob))

	cond := []FilterCondition0{
		{FieldKey: ConditionALEAppID, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_BYTE_BLOB_TYPE, Value: uint64(uintptr(unsafe.Pointer(appBlob)))}},
		{FieldKey: ConditionIPProtocol, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT8, Value: 17}},
		{FieldKey: ConditionIPRemotePort, MatchType: FWP_MATCH_EQUAL, ConditionValue: Value0{Type: FWP_UINT16, Value: 443}},
	}
	k4 := deterministicTunnelGUID(exePath, 4)
	k6 := deterministicTunnelGUID(exePath, 6)
	if err := e.addSimpleFilterLocked(k4, "AEGIS Tunnel QUIC V4", LayerALEAuthConnectV4, 0, 14, FWP_ACTION_PERMIT, cond); err != nil {
		return err
	}
	return e.addSimpleFilterLocked(k6, "AEGIS Tunnel QUIC V6", LayerALEAuthConnectV6, 0, 14, FWP_ACTION_PERMIT, cond)
}

// RemoveAllAegisObjects cleanly removes all AEGIS WFP filters, sublayer, and provider (for rescue/uninstall).
func RemoveAllAegisObjects() error {
	eng, err := OpenEngine("AEGIS Cleanup", false)
	if err != nil {
		return err
	}
	defer eng.Close()

	keys := []windows.GUID{
		FilterBlockV4Key, FilterBlockV6Key,
		FilterFlowBlockV4Key, FilterFlowBlockV6Key,
		FilterPermitLoopV4Key, FilterPermitLoopV6Key,
		FilterPermitDHCPV4Key, FilterPermitDHCPV6Key,
		FilterPermitProbeV4Key, FilterPermitProbeV6Key,
		FilterQUICBlockV4Key, FilterQUICBlockV6Key,
		FilterDynamicPermitV4Key, FilterDynamicPermitV6Key,
		FilterDynamicFlowV4Key, FilterDynamicFlowV6Key,
		FilterBlockProbePortsV4Key, FilterBlockProbePortsV6Key,
	}
	for _, k := range keys {
		g := k
		_, _, _ = procFwpmFilterDeleteByKey0.Call(uintptr(eng.handle), uintptr(unsafe.Pointer(&g)))
	}
	sl := SublayerKey
	_, _, _ = procFwpmSubLayerDeleteByKey0.Call(uintptr(eng.handle), uintptr(unsafe.Pointer(&sl)))
	pv := ProviderKey
	_, _, _ = procFwpmProviderDeleteByKey0.Call(uintptr(eng.handle), uintptr(unsafe.Pointer(&pv)))
	return nil
}

// VerifyGatePresent checks if core persistent gate filters still exist in BFE.
func (e *Engine) VerifyGatePresent() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == 0 {
		return false
	}
	for _, k := range []windows.GUID{FilterBlockV4Key, FilterBlockV6Key, FilterQUICBlockV4Key} {
		g := k
		var ptr unsafe.Pointer
		r1, _, _ := procFwpmFilterGetByKey0.Call(uintptr(e.handle), uintptr(unsafe.Pointer(&g)), uintptr(unsafe.Pointer(&ptr)))
		if ptr != nil {
			freeWFP(ptr)
		}
		if r1 != 0 {
			return false
		}
	}
	return true
}

func (e *Engine) addSimpleFilterLocked(key windows.GUID, name string, layer windows.GUID, flags uint32, weight uint64, action uint32, conds []FilterCondition0) error {
	nPtr, _ := windows.UTF16PtrFromString(name)
	var condPtr *FilterCondition0
	if len(conds) > 0 {
		condPtr = &conds[0]
	}
	var provPtr *windows.GUID
	if !e.dynamic {
		provPtr = &ProviderKey
	}
	f := Filter0{
		FilterKey:           key,
		DisplayData:         DisplayData0{Name: nPtr},
		Flags:               flags,
		ProviderKey:         provPtr,
		LayerKey:            layer,
		SubLayerKey:         SublayerKey,
		Weight:              Value0{Type: FWP_UINT8, Value: weight},
		NumFilterConditions: uint32(len(conds)),
		FilterCondition:     condPtr,
		Action:              Action0{Type: action},
	}
	var id uint64
	r1, _, _ := procFwpmFilterAdd0.Call(uintptr(e.handle), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(nPtr)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(&f)
	if r1 != 0 && uint32(r1) != FWP_E_ALREADY_EXISTS {
		return fmt.Errorf("FwpmFilterAdd0(%s): 0x%08x", name, uint32(r1))
	}
	return nil
}

func getAppIDBlob(exePath string) (*ByteBlob, error) {
	p, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}
	var blob *ByteBlob
	r1, _, _ := procFwpmGetAppIdFromFileName0.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob)))
	if r1 != 0 || blob == nil {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%s): 0x%08x", exePath, uint32(r1))
	}
	return blob, nil
}

func freeWFP(ptr unsafe.Pointer) {
	if ptr != nil {
		p := ptr
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&p)))
	}
}

func deterministicTunnelGUID(s string, ver byte) windows.GUID {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%s", ver, strings.ToLower(s))))
	var g windows.GUID
	g.Data1 = binary.LittleEndian.Uint32(sum[0:4])
	g.Data2 = binary.LittleEndian.Uint16(sum[4:6])
	g.Data3 = (binary.LittleEndian.Uint16(sum[6:8]) & 0x0FFF) | 0x4000
	copy(g.Data4[:], sum[8:16])
	g.Data4[0] = (g.Data4[0] & 0x3F) | 0x80
	return g
}

func deterministicShadowGUID(tag string) windows.GUID {
	sum := sha256.Sum256([]byte("shadow:" + tag))
	var g windows.GUID
	g.Data1 = binary.LittleEndian.Uint32(sum[0:4])
	g.Data2 = binary.LittleEndian.Uint16(sum[4:6])
	g.Data3 = (binary.LittleEndian.Uint16(sum[6:8]) & 0x0FFF) | 0x4000
	copy(g.Data4[:], sum[8:16])
	g.Data4[0] = (g.Data4[0] & 0x3F) | 0x80
	return g
}

func mustGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString("{" + s + "}")
	if err != nil {
		panic(err)
	}
	return g
}
