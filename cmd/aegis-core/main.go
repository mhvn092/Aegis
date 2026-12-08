package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"aegis/internal/assets"
	"aegis/internal/classify"
	"aegis/internal/failover"
	"aegis/internal/flow"
	"aegis/internal/guard"
	"aegis/internal/ipc"
	"aegis/internal/pathfilter"
	"aegis/internal/store"
	"aegis/internal/wfp"
	"aegis/internal/windivert"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

type coreService struct {
	dataDir string
	binDir  string
}

func main() {
	console := flag.Bool("console", false, "run interactively in console mode")
	dataDir := flag.String("data-dir", store.DefaultProgramDataDir, "data directory")
	binDir := flag.String("bin-dir", filepath.Join(store.DefaultInstallDir, "bin"), "binary directory")
	flag.Parse()

	cs := &coreService{dataDir: *dataDir, binDir: *binDir}
	if *console || !guard.IsRunningAsService() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cs.run(ctx)
		return
	}
	if err := svc.Run(guard.ServiceCore, cs); err != nil {
		log.Fatalf("svc.Run(%s): %v", guard.ServiceCore, err)
	}
}

func (cs *coreService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		cs.run(ctx)
	}()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			cancel()
			<-done
			changes <- svc.Status{State: svc.Stopped}
			return false, 0
		}
	}
	return false, 0
}

func (cs *coreService) run(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			_ = failover.WriteCrashRecord(cs.dataDir, failover.CrashRecord{
				Timestamp: time.Now().UTC(),
				Reason:    fmt.Sprintf("panic: %v", r),
				Stack:     string(debug.Stack()),
			})
			os.Exit(2)
		}
	}()

	_ = guard.HardenCurrentProcessDACL()

	stMgr := store.NewManager(store.NewWindowsBackend(cs.dataDir), nil)
	st, _ := stMgr.LoadState()
	rules, _ := stMgr.LoadRules()

	classifier := classify.NewClassifier(rules.UserBlocks, rules.SyncDomains, rules.Appeals)
	procTable := flow.NewProcessTable()

	var trustedMu sync.RWMutex
	trustedMap := make(map[string]store.TrustedApp) // lowercase exePath -> TrustedApp
	trustedPIDs := make(map[uint32]bool)
	setTrusted := func(apps []store.TrustedApp) {
		m := make(map[string]store.TrustedApp, len(apps))
		for _, a := range apps {
			m[strings.ToLower(a.ExePath)] = a
		}
		trustedMu.Lock()
		trustedMap = m
		trustedPIDs = make(map[uint32]bool)
		trustedMu.Unlock()
	}
	appliedTrustedApps := append([]store.TrustedApp(nil), st.TrustedApps...)
	setTrusted(appliedTrustedApps)

	isTrustedPID := func(pid uint32) bool {
		if pid == 4 {
			// System process (WireGuardNT sends from kernel) (§3.6)
			return true
		}
		trustedMu.RLock()
		cached, ok := trustedPIDs[pid]
		trustedMu.RUnlock()
		if ok {
			return cached
		}
		exePath, ok := queryProcessExePath(pid)
		if !ok {
			return false
		}
		trustedMu.RLock()
		app, listed := trustedMap[strings.ToLower(exePath)]
		trustedMu.RUnlock()
		verified := false
		if listed {
			if sum, err := hashFile(exePath); err == nil && strings.EqualFold(sum, app.SHA256) {
				verified = true
			}
		}
		trustedMu.Lock()
		trustedPIDs[pid] = verified
		trustedMu.Unlock()
		return verified
	}

	engine := flow.NewEngine(classifier, procTable, isTrustedPID)
	engine.SetSelfPID(uint32(os.Getpid()))
	engine.SetObserveOnly(st.NetMode == store.ModeObserve)

	// Hold exclusive read locks on sibling and WinDivert files (§6.3)
	sentinelPath := filepath.Join(cs.binDir, "AegisSentinel.exe")
	if h, err := guard.LockBinaryReadOnly(sentinelPath); err == nil {
		defer windows.CloseHandle(h)
	}

	// Ensure WinDivert assets exist and load WinDivert.dll
	_, _ = guard.RepairAssetIfCorrupt(filepath.Join(cs.binDir, "WinDivert.dll"), assets.WinDivertDLL)
	_, _ = guard.RepairAssetIfCorrupt(filepath.Join(cs.binDir, "WinDivert64.sys"), assets.WinDivertSYS)
	if err := windivert.LoadDLL(cs.binDir); err != nil {
		// Try fallback next to executable
		exeDir, _ := os.Executable()
		_ = windivert.LoadDLL(filepath.Dir(exeDir))
	}

	var modeMu sync.Mutex
	curMode := st.NetMode
	var curFilter string
	var curShadowKey string
	var dynWFP *wfp.Engine
	var hNet *windivert.Handle
	var hFlow *windivert.Handle
	var pktLoopCancel context.CancelFunc
	var pfServer *pathfilter.Server
	var caInstalled bool

	var lastDriverErrMu sync.Mutex
	var lastDriverErr string
	var dynWFPErr string
	setDriverErr := func(s string) {
		lastDriverErrMu.Lock()
		lastDriverErr = s
		lastDriverErrMu.Unlock()
	}
	getDriverErr := func() string {
		lastDriverErrMu.Lock()
		defer lastDriverErrMu.Unlock()
		return lastDriverErr
	}
	setDynWFPErr := func(s string) {
		lastDriverErrMu.Lock()
		dynWFPErr = s
		lastDriverErrMu.Unlock()
	}
	getDynWFPErr := func() string {
		lastDriverErrMu.Lock()
		defer lastDriverErrMu.Unlock()
		return dynWFPErr
	}

	applyNetMode := func(newMode store.NetMode, apps []store.TrustedApp) {
		modeMu.Lock()
		defer modeMu.Unlock()

		engine.SetObserveOnly(newMode == store.ModeObserve)
		trustedChanged := !trustedAppsEqual(appliedTrustedApps, apps)
		if trustedChanged {
			setTrusted(apps)
		}

		// Manage dynamic WFP permit session (§6.1)
		needPermit := newMode == store.ModeNormal || newMode == store.ModeRecovering
		if needPermit {
			dynWFPNewlyOpened := false
			if dynWFP == nil {
				w, err := wfp.OpenEngine("AegisCore Dynamic Permit", true)
				if err != nil {
					setDynWFPErr(err.Error())
				} else if err := w.InstallDynamicPermit(); err != nil {
					setDynWFPErr(err.Error())
					_ = w.Close()
				} else {
					dynWFP = w
					dynWFPNewlyOpened = true
					setDynWFPErr("")
				}
			}
			if dynWFP != nil && (dynWFPNewlyOpened || trustedChanged) {
				for _, a := range apps {
					_ = dynWFP.PermitTrustedTunnelAppQUIC(a.ExePath)
				}
			}
		} else {
			if dynWFP != nil {
				_ = dynWFP.Close()
				dynWFP = nil
			}
			setDynWFPErr("")
			curShadowKey = ""
		}
		if trustedChanged {
			appliedTrustedApps = append([]store.TrustedApp(nil), apps...)
		}

		// Manage targeted local HTTPS path filter for mixed platforms (Reddit & 4chan)
		needPathFilter := newMode == store.ModeNormal || newMode == store.ModeRecovering
		if needPathFilter && pfServer == nil {
			if ca, err := pathfilter.LoadOrCreateCA(cs.dataDir, classifier.IsMixedPlatform); err == nil {
				if !caInstalled {
					if err := ca.InstallRootCA(); err == nil {
						caInstalled = true
					}
				}
				srv := pathfilter.NewServer(ca, classifier.IsMixedPlatform, func(domain, reqPath string, blocked bool, reason string) {
					engine.RecordExternalEvent(domain, reqPath, reason, blocked, false)
				})
				srv.SetSocketTracker(func(protoNum uint8, localAddr net.Addr, add bool) {
					if add {
						engine.RegisterSelfSocket(protoNum, localAddr)
					} else {
						engine.UnregisterSelfSocket(protoNum, localAddr)
					}
				})
				if err := srv.Start(); err != nil {
					log.Printf("pathfilter.Start error: %v", err)
				} else {
					pfServer = srv
				}
			}
		} else if !needPathFilter && pfServer != nil {
			pfServer.Stop()
			pfServer = nil
		}

		// Manage WinDivert handles (restart if switching OBSERVE <-> NORMAL or active TUN interface changes)
		needDivert := newMode == store.ModeObserve || newMode == store.ModeNormal || newMode == store.ModeRecovering
		var flags uint64
		if newMode == store.ModeObserve {
			flags = windivert.FlagSniff | windivert.FlagRecvOnly
		}

		var topo windivert.TunnelTopology
		desiredFilter := windivert.NetworkFilter
		desiredShadowKey := ""
		if needPermit {
			topo = windivert.DetectTunnelTopology()
			if len(topo.ActiveTunIfIdxs) > 0 && len(topo.ShadowedIPv4s) > 0 {
				desiredFilter = windivert.BuildNetworkFilter(topo.ActiveTunIfIdxs)
				desiredShadowKey = topo.Key() + "|" + trustedAppsKey(apps)
			}
		}

		reopenDivert := (needDivert && hNet == nil) ||
			(!needDivert && hNet != nil) ||
			(newMode != curMode && hNet != nil) ||
			(needDivert && hNet != nil && desiredFilter != curFilter)

		syncWinDivert := func(scopeEvent string) {
			if !reopenDivert {
				return
			}
			if pktLoopCancel != nil {
				pktLoopCancel()
				pktLoopCancel = nil
			}
			if hNet != nil {
				_ = hNet.Close()
				hNet = nil
			}
			if hFlow != nil {
				_ = hFlow.Close()
				hFlow = nil
			}
			curFilter = ""
			if !needDivert {
				return
			}
			var openErr error
			_ = guard.EnsureWinDivertServiceEnabled(filepath.Join(cs.binDir, "WinDivert64.sys"))
			hFlow, _ = windivert.Open(windivert.FlowFilter, windivert.LayerFlow, 0, windivert.FlagSniff|windivert.FlagRecvOnly)
			hNet, openErr = windivert.Open(desiredFilter, windivert.LayerNetwork, windivert.PriorityLowest, flags)
			if openErr != nil {
				setDriverErr(openErr.Error())
				log.Printf("WinDivertOpen error: %v", openErr)
				_, _ = ipc.Call(ipc.PipeHydra, ipc.Request{
					Command:      "hydra-ping",
					DriverFailed: true,
					DriverError:  openErr.Error(),
				}, 2*time.Second)
				return
			}
			curFilter = desiredFilter
			setDriverErr("")
			procTable.RefreshFromOS()
			if scopeEvent != "" {
				engine.RecordExternalEvent("tun-scope", "", scopeEvent, false, false)
			}
			pCtx, pCancel := context.WithCancel(ctx)
			pktLoopCancel = pCancel
			if hFlow != nil {
				go runFlowLoop(pCtx, hFlow, procTable)
			}
			go runPacketLoop(pCtx, hNet, engine, flags != 0)
		}

		// Transition ordering:
		// - Entering/updating shadowed TUN mode: install shadow WFP guard BEFORE scoping WinDivert.
		// - Leaving shadowed TUN mode: restore WinDivert to all interfaces BEFORE clearing shadow WFP guard.
		if desiredShadowKey != "" {
			if dynWFP != nil && desiredShadowKey != curShadowKey {
				if err := dynWFP.SyncShadowedInterfaceGuard(topo.ShadowedIPv4s, trustedAppExePaths(apps)); err != nil {
					setDynWFPErr(err.Error())
				} else {
					setDynWFPErr("")
					curShadowKey = desiredShadowKey
				}
			}
			syncWinDivert(fmt.Sprintf("ifIdx=%v shadow=%v", topo.ActiveTunIfIdxs, topo.ShadowedIPv4s))
		} else {
			scopeMsg := ""
			if curShadowKey != "" {
				scopeMsg = "all-interfaces"
			}
			syncWinDivert(scopeMsg)
			if curShadowKey != "" {
				if dynWFP != nil {
					dynWFP.ClearShadowedInterfaceGuard()
				}
				curShadowKey = ""
			}
		}
		curMode = newMode
	}

	applyNetMode(st.NetMode, st.TrustedApps)

	// 1s Hydra Heartbeat + Prune + Mutual Repair loop (§6.2)
	var lastSentSeq uint64
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	pruneTick := 0
	for {
		select {
		case <-ctx.Done():
			if pktLoopCancel != nil {
				pktLoopCancel()
			}
			if pfServer != nil {
				pfServer.Stop()
			}
			if hNet != nil {
				_ = hNet.Close()
			}
			if hFlow != nil {
				_ = hFlow.Close()
			}
			if dynWFP != nil {
				_ = dynWFP.Close()
			}
			return
		case <-ticker.C:
			pruneTick++
			if pruneTick%10 == 0 {
				engine.PruneExpired(time.Now())
			}

			allowed, blocked := engine.Stats()
			recent := engine.RecentLogs(false, 64)
			var deltaLogs []flow.LogEntry
			for i := len(recent) - 1; i >= 0; i-- {
				if recent[i].Seq > lastSentSeq {
					deltaLogs = append(deltaLogs, recent[i])
					lastSentSeq = recent[i].Seq
				}
			}

			curErr := getDriverErr()
			combinedErr := curErr
			if wfpErr := getDynWFPErr(); wfpErr != "" {
				if combinedErr != "" {
					combinedErr += "; "
				}
				combinedErr += "core-wfp: " + wfpErr
			}
			resp, err := ipc.Call(ipc.PipeHydra, ipc.Request{
				Command:        "hydra-ping",
				AllowedPackets: allowed,
				BlockedPackets: blocked,
				DriverFailed:   curErr != "",
				DriverError:    combinedErr,
				Logs:           deltaLogs,
			}, 1500*time.Millisecond)

			if err != nil {
				// Sentinel unreachable: verify & respawn Sentinel if not in Maintenance (§6.2)
				curSt, _ := stMgr.LoadState()
				if curSt.NetMode != store.ModeMaintenance && curSt.UnsealState != store.UnsealUnsealed {
					_, _ = guard.RepairAssetIfCorrupt(sentinelPath, assets.SentinelExe)
					_ = guard.StartServiceByName(guard.ServiceSentinel)
				}
				continue
			}

			if resp.OK {
				if resp.Rules != nil {
					classifier.UpdateDynamic(resp.Rules.UserBlocks, resp.Rules.SyncDomains, resp.Rules.Appeals)
				}
				if resp.NetMode != "" {
					applyNetMode(resp.NetMode, resp.TrustedApps)
				}
			}
		}
	}
}

func runFlowLoop(ctx context.Context, h *windivert.Handle, pt *flow.ProcessTable) {
	pktBuf := make([]byte, 128)
	var addr windivert.Address
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, err := h.Recv(pktBuf, &addr)
		if err != nil {
			return
		}
		fd := addr.Flow()
		srcIP, dstIP := windivert.FlowAddrs(fd, addr.IPv6())
		t := flow.Tuple{
			Proto:   fd.Protocol,
			SrcIP:   srcIP,
			DstIP:   dstIP,
			SrcPort: fd.LocalPort,
			DstPort: fd.RemotePort,
		}
		if addr.Event() == windivert.EventFlowEstablished {
			pt.Set(t, fd.ProcessId)
		} else if addr.Event() == windivert.EventFlowDeleted {
			pt.Delete(t)
		}
	}
}

func runPacketLoop(ctx context.Context, h *windivert.Handle, eng *flow.Engine, sniffOnly bool) {
	buf := make([]byte, 65535)
	var addr windivert.Address
	var lastSendErrAt time.Time

	sendPacket := func(pkt []byte, a *windivert.Address) {
		if len(pkt) == 0 {
			return
		}
		windivert.CalcChecksums(pkt, a, 0)
		if _, err := h.Send(pkt, a); err != nil {
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			if now.Sub(lastSendErrAt) >= 5*time.Second {
				lastSendErrAt = now
				eng.RecordExternalEvent("windivert-send", "", err.Error(), true, false)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		nBytes, err := h.Recv(buf, &addr)
		if err != nil || nBytes <= 0 {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		raw := buf[:nBytes]
		if sniffOnly {
			eng.InspectPacket(raw, addr.Loopback(), time.Now())
			continue
		}

		dec := eng.InspectPacket(raw, addr.Loopback(), time.Now())
		switch dec.Action {
		case flow.ActionPass:
			for _, hp := range dec.HeldPackets {
				aCopy := addr
				sendPacket(hp, &aCopy)
			}
			if len(dec.HeldPackets) == 0 {
				aCopy := addr
				sendPacket(raw, &aCopy)
			}
		case flow.ActionHold:
			// Buffered in flow table awaiting handshake completion
		case flow.ActionBlockDrop:
			// Drop silently
		case flow.ActionBlockRST, flow.ActionInjectReply:
			if len(dec.ReplyPacket) > 0 {
				replyAddr := addr
				replyAddr.SetInboundReply(addr.Loopback(), addr.IPv6())
				sendPacket(dec.ReplyPacket, &replyAddr)
			}
		}
	}
}

func queryProcessExePath(pid uint32) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	var buf [windows.MAX_PATH]uint16
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err != nil {
		return "", false
	}
	return windows.UTF16ToString(buf[:sz]), true
}

func hashFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func trustedAppExePaths(apps []store.TrustedApp) []string {
	paths := make([]string, 0, len(apps))
	for _, a := range apps {
		if strings.TrimSpace(a.ExePath) != "" {
			paths = append(paths, a.ExePath)
		}
	}
	return paths
}

func trustedAppsKey(apps []store.TrustedApp) string {
	parts := make([]string, 0, len(apps))
	for _, a := range apps {
		parts = append(parts, strings.ToLower(a.ExePath)+"="+strings.ToLower(a.SHA256))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func trustedAppsEqual(a, b []store.TrustedApp) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i].ExePath, b[i].ExePath) || !strings.EqualFold(a[i].SHA256, b[i].SHA256) {
			return false
		}
	}
	return true
}

var _ = unsafe.Sizeof(0)
