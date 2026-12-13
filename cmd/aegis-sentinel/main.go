package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"aegis/internal/assets"
	"aegis/internal/classify"
	"aegis/internal/failover"
	"aegis/internal/flow"
	"aegis/internal/guard"
	"aegis/internal/ipc"
	"aegis/internal/lists"
	"aegis/internal/odysseus"
	"aegis/internal/recovery"
	"aegis/internal/store"
	"aegis/internal/wfp"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

type sentinelService struct {
	dataDir string
	binDir  string
}

func main() {
	console := flag.Bool("console", false, "run interactively in console mode")
	dataDir := flag.String("data-dir", store.DefaultProgramDataDir, "data directory")
	binDir := flag.String("bin-dir", filepath.Join(store.DefaultInstallDir, "bin"), "binary directory")
	flag.Parse()

	ss := &sentinelService{dataDir: *dataDir, binDir: *binDir}
	if *console || !guard.IsRunningAsService() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ss.run(ctx)
		return
	}
	if err := svc.Run(guard.ServiceSentinel, ss); err != nil {
		log.Fatalf("svc.Run(%s): %v", guard.ServiceSentinel, err)
	}
}

func (ss *sentinelService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ss.run(ctx)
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

func (ss *sentinelService) run(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			_ = failover.WriteCrashRecord(ss.dataDir, failover.CrashRecord{
				Timestamp: time.Now().UTC(),
				Reason:    fmt.Sprintf("sentinel panic: %v", r),
				Stack:     string(debug.Stack()),
			})
			os.Exit(2)
		}
	}()

	_ = guard.HardenCurrentProcessDACL()

	stMgr := store.NewManager(store.NewWindowsBackend(ss.dataDir), nil)
	odyMgr := odysseus.NewManager(stMgr, odysseus.RealClock{})
	odyMgr.ReconcileAtBoot(ctx)

	rulesDB, _ := stMgr.LoadRules()
	classifier := classify.NewClassifier(rulesDB.UserBlocks, rulesDB.SyncDomains, rulesDB.Appeals)

	st := odyMgr.State()
	ctrl := failover.NewController(st.NetMode, st.LimpHistory)
	if ctrl.Mode() == store.ModeObserve {
		enrollCompanionTunnelsInObserve(odyMgr)
		st = odyMgr.State()
	}
	prober := &failover.RealProber{}

	corePath := filepath.Join(ss.binDir, "AegisCore.exe")
	sentinelPath := filepath.Join(ss.binDir, "AegisSentinel.exe")
	wdDLLPath := filepath.Join(ss.binDir, "WinDivert.dll")
	wdSYSPath := filepath.Join(ss.binDir, "WinDivert64.sys")

	if h, err := guard.LockBinaryReadOnly(corePath); err == nil {
		defer windows.CloseHandle(h)
	}

	var mu sync.Mutex
	lastCorePing := time.Now()
	var coreAllowed, coreBlocked uint64
	var lastDriverError string
	var lastWFPError string
	var recentLogs []flow.LogEntry
	var blockedLogs []flow.LogEntry
	var gateWFP *wfp.Engine
	var limpDynamicWFP *wfp.Engine

	type serverChallenge struct {
		Command   string
		Prompt    string
		CreatedAt time.Time
	}
	challenges := make(map[string]serverChallenge)

	verifyChallengeLocked := func(cmd string, req ipc.Request) error {
		ch, ok := challenges[req.ChallengeID]
		if !ok {
			return errors.New("missing or expired server challenge; run via aegis CLI")
		}
		if ch.Command != cmd {
			return errors.New("challenge command mismatch")
		}
		minElapsed := time.Duration(len(ch.Prompt)) * 20 * time.Millisecond
		if time.Since(ch.CreatedAt) < minElapsed {
			return fmt.Errorf("challenge completed too fast (human typing required)")
		}
		if req.ChallengeAnswer != ch.Prompt {
			return errors.New("challenge answer mismatch")
		}
		delete(challenges, req.ChallengeID)
		return nil
	}

	syncWFPForMode := func(mode store.NetMode) {
		needGate := mode == store.ModeNormal || mode == store.ModeRecovering || mode == store.ModeLimp
		if needGate {
			var wfpErr string
			if gateWFP == nil {
				w, err := wfp.OpenEngine("AegisSentinel Gate", false)
				if err != nil {
					wfpErr = err.Error()
				} else {
					gateWFP = w
				}
			}
			if gateWFP != nil && !gateWFP.VerifyGatePresent() {
				if err := gateWFP.EnsureGateInstalled(sentinelPath); err != nil {
					wfpErr = err.Error()
				}
			}
			lastWFPError = wfpErr
		} else {
			if gateWFP != nil {
				_ = gateWFP.Close()
				gateWFP = nil
			}
			_ = wfp.RemoveAllAegisObjects()
			lastWFPError = ""
		}

		// In LIMP mode, Sentinel holds the dynamic permit so internet works while
		// hosts, policies, and WFP QUIC block remain active (§7.2).
		if mode == store.ModeLimp {
			if limpDynamicWFP == nil {
				w, err := wfp.OpenEngine("AegisSentinel LIMP Permit", true)
				if err != nil {
					lastWFPError = err.Error()
				} else if err := w.InstallDynamicPermit(); err != nil {
					lastWFPError = err.Error()
					_ = w.Close()
				} else {
					limpDynamicWFP = w
				}
			}
		} else if limpDynamicWFP != nil {
			_ = limpDynamicWFP.Close()
			limpDynamicWFP = nil
		}
	}

	verifyAndRepairAssets := func() bool {
		r1, e1 := guard.RepairAssetIfCorrupt(corePath, assets.CoreExe)
		r2, e2 := guard.RepairAssetIfCorrupt(wdDLLPath, assets.WinDivertDLL)
		r3, e3 := guard.RepairAssetIfCorrupt(wdSYSPath, assets.WinDivertSYS)
		if e1 != nil || e2 != nil || e3 != nil {
			return false
		}
		// If any asset had to be repaired, tampering occurred (§7.1).
		return !(r1 || r2 || r3)
	}

	// Hydra Server (Core <-> Sentinel)
	hydraSrv := ipc.NewServer(ipc.PipeHydra, true, func(req ipc.Request) ipc.Response {
		mu.Lock()
		defer mu.Unlock()
		lastCorePing = time.Now()
		coreAllowed = req.AllowedPackets
		coreBlocked = req.BlockedPackets
		lastDriverError = req.DriverError
		if len(req.Logs) > 0 {
			recentLogs = append(recentLogs, req.Logs...)
			if len(recentLogs) > 512 {
				recentLogs = recentLogs[len(recentLogs)-512:]
			}
			for _, entry := range req.Logs {
				if entry.Blocked {
					blockedLogs = append(blockedLogs, entry)
				}
			}
			if len(blockedLogs) > 256 {
				blockedLogs = blockedLogs[len(blockedLogs)-256:]
			}
		}
		if req.DriverFailed {
			integrityOK := verifyAndRepairAssets()
			newMode := ctrl.HandleDriverFailure(time.Now().UTC(), integrityOK)
			_ = odyMgr.UpdateState(func(s *store.PersistentState) {
				s.NetMode = newMode
				s.LimpHistory = ctrl.LimpHistory()
			})
			syncWFPForMode(newMode)
		}

		curSt := odyMgr.State()
		return ipc.Response{
			OK:          true,
			NetMode:     ctrl.Mode(),
			Rules:       &rulesDB,
			TrustedApps: curSt.TrustedApps,
		}
	})
	go func() { _ = hydraSrv.Serve(ctx) }()

	// Control Server (CLI <-> Sentinel)
	ctlSrv := ipc.NewServer(ipc.PipeControl, false, func(req ipc.Request) ipc.Response {
		mu.Lock()
		defer mu.Unlock()

		switch req.Command {
		case "status":
			curSt := odyMgr.State()
			probe := ctrl.LastProbe()
			drvErr := lastDriverError
			if lastWFPError != "" {
				if drvErr != "" {
					drvErr += "; "
				}
				drvErr += "wfp: " + lastWFPError
			}
			sp := &ipc.StatusPayload{
				NetMode:        ctrl.Mode(),
				UnsealState:    curSt.UnsealState,
				BurnInArmed:    curSt.BurnInArmed,
				CoreAlive:      time.Since(lastCorePing) < 4*time.Second,
				AllowedPackets: coreAllowed,
				BlockedPackets: coreBlocked,
				TrustedApps:    curSt.TrustedApps,
				PendingTunnels: len(curSt.PendingTunnels),
				PendingAppeals: len(curSt.PendingAppeals),
				LimpHistory:    ctrl.LimpHistory(),
				LastProbeOK:    !probe.BrokenByUs && probe.FilteredOK > 0,
				DriverError:    drvErr,
			}
			if !probe.Timestamp.IsZero() {
				sp.LastProbeTime = probe.Timestamp.Format(time.RFC3339)
				detail := fmt.Sprintf("filtered=%d/%d exempt=%d/%d", probe.FilteredOK, len(probe.Results), probe.ExemptOK, len(probe.Results))
				if probe.FilteredOK == 0 {
					for _, r := range probe.Results {
						if r.FilteredError != "" {
							detail += " err=" + r.FilteredError
							break
						}
						if r.ExemptError != "" {
							detail += " exemptErr=" + r.ExemptError
							break
						}
					}
				}
				sp.ProbeDetail = detail
			}
			if curSt.UnsealState == store.UnsealCooldown && curSt.CooldownTargetNs > curSt.CooldownElapsedNs {
				sp.CooldownRemain = time.Duration(curSt.CooldownTargetNs - curSt.CooldownElapsedNs).Round(time.Second).String()
			}
			if curSt.UnsealState == store.UnsealConfirmWindow {
				sp.ConfirmRemain = time.Duration(curSt.ConfirmRemainingNs).Round(time.Second).String()
			}
			if curSt.NetMode == store.ModeMaintenance && curSt.PauseRemainingNs > 0 {
				sp.PauseRemain = time.Duration(curSt.PauseRemainingNs).Round(time.Second).String()
			}
			if !curSt.BurnInArmed && !curSt.EnforcedAt.IsZero() {
				rem := odysseus.BurnInDuration - time.Since(curSt.EnforcedAt)
				if rem > 0 {
					sp.BurnInRemaining = rem.Round(time.Minute).String()
				}
			}
			return ipc.Response{OK: true, Status: sp}

		case "test":
			res := classifier.Classify(req.Domain)
			return ipc.Response{OK: true, Verdict: res.Verdict.String(), Reason: res.Reason, Message: res.Normalized}

		case "log":
			src := recentLogs
			if req.Flag {
				src = blockedLogs
			}
			var out []flow.LogEntry
			for i := len(src) - 1; i >= 0; i-- {
				out = append(out, src[i])
				if req.Limit > 0 && len(out) >= req.Limit {
					break
				}
			}
			return ipc.Response{OK: true, Logs: out}

		case "block":
			if !classifier.AddUserBlock(req.Domain) {
				return ipc.Response{OK: false, Error: "domain is invalid or on protected allowlist (YouTube/Google cannot be blocked)"}
			}
			norm, _ := classify.NormalizeDomain(req.Domain)
			rulesDB.UserBlocks = append(rulesDB.UserBlocks, norm)
			_ = stMgr.SaveRules(rulesDB)
			_ = guard.SyncHostsSection("", rulesDB.UserBlocks, ctrl.Mode() == store.ModeNormal || ctrl.Mode() == store.ModeLimp)
			return ipc.Response{OK: true, Message: "permanently blocked " + norm}

		case "challenge-start":
			targetCmd := req.Domain
			charLen := 0
			switch targetCmd {
			case "appeal", "tunnel-add":
				charLen = 150
			case "unseal-request", "unseal-confirm":
				charLen = 500
			default:
				return ipc.Response{OK: false, Error: "unknown challenge target"}
			}
			var prompt string
			for rem := charLen; rem > 0; {
				n := odysseus.SegmentLen
				if rem < n {
					n = rem
				}
				seg, err := odysseus.GenerateSegment(n)
				if err != nil {
					return ipc.Response{OK: false, Error: err.Error()}
				}
				prompt += seg
				rem -= n
			}
			var idRaw [16]byte
			_, _ = rand.Read(idRaw[:])
			cid := hex.EncodeToString(idRaw[:])
			// Prune old challenges (>30m)
			for k, v := range challenges {
				if time.Since(v.CreatedAt) > 30*time.Minute {
					delete(challenges, k)
				}
			}
			challenges[cid] = serverChallenge{
				Command:   targetCmd,
				Prompt:    prompt,
				CreatedAt: time.Now(),
			}
			return ipc.Response{OK: true, ChallengeID: cid, ChallengePrompt: prompt}

		case "appeal":
			if err := verifyChallengeLocked("appeal", req); err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			res := classifier.Classify(req.Domain)
			if !res.Verdict.IsAppealable() {
				return ipc.Response{OK: false, Error: fmt.Sprintf("verdict %s is not appealable (only BLOCK_HEURISTIC or BLOCK_SYNC)", res.Verdict)}
			}
			_ = odyMgr.UpdateState(func(s *store.PersistentState) {
				s.PendingAppeals = append(s.PendingAppeals, store.PendingAppeal{
					Domain:      res.Normalized,
					RemainingNs: int64(odysseus.AppealDelay),
				})
			})
			return ipc.Response{OK: true, Message: fmt.Sprintf("appeal queued for %s (24h monotonic timer)", res.Normalized)}

		case "tunnel-add":
			if err := verifyChallengeLocked("tunnel-add", req); err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			sum, err := sha256OfFile(req.ExePath)
			if err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			_ = odyMgr.UpdateState(func(s *store.PersistentState) {
				s.PendingTunnels = append(s.PendingTunnels, store.PendingTunnelAdd{
					ExePath:     req.ExePath,
					SHA256:      sum,
					RemainingNs: int64(odysseus.TunnelAddDelay),
				})
			})
			return ipc.Response{OK: true, Message: fmt.Sprintf("tunnel %s queued; activates after 30m monotonic timer", filepath.Base(req.ExePath))}

		case "tunnel-scan":
			before, after := 0, 0
			_ = odyMgr.UpdateState(func(s *store.PersistentState) {
				before = len(s.TrustedApps)
				s.TrustedApps = guard.DiscoverTrustedTunnels(s.TrustedApps)
				after = len(s.TrustedApps)
			})
			return ipc.Response{OK: true, Message: fmt.Sprintf("trusted tunnels scanned: %d -> %d apps enrolled", before, after)}

		case "enforce":
			_ = odyMgr.Enforce()
			ctrl.SetMode(store.ModeNormal)
			syncWFPForMode(store.ModeNormal)
			_ = guard.SyncHostsSection("", rulesDB.UserBlocks, true)
			_ = guard.SyncProxyBypassForMixedPlatforms(true)
			_ = guard.ApplyBrowserPolicies(true, odyMgr.State().LockBrowserProxy)
			return ipc.Response{OK: true, Message: "enforcement active (7-day burn-in started)"}

		case "arm-now":
			_ = odyMgr.ArmNow()
			return ipc.Response{OK: true, Message: "48h Odysseus lock armed immediately"}

		case "unseal-request":
			if err := verifyChallengeLocked("unseal-request", req); err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			_ = odyMgr.RequestUnseal()
			return ipc.Response{OK: true, Message: "unseal cooldown started"}

		case "unseal-confirm":
			if err := verifyChallengeLocked("unseal-confirm", req); err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			if !odyMgr.ConfirmUnseal() {
				return ipc.Response{OK: false, Error: "not inside 2h confirmation window"}
			}
			ctrl.SetMode(store.ModeMaintenance)
			syncWFPForMode(store.ModeMaintenance)
			_ = guard.SyncHostsSection("", nil, false)
			_ = guard.SyncProxyBypassForMixedPlatforms(false)
			_ = guard.ApplyBrowserPolicies(false, false)
			_ = guard.HardenServiceDACL(guard.ServiceCore, true)
			_ = guard.HardenServiceDACL(guard.ServiceSentinel, true)
			return ipc.Response{OK: true, Message: "system UNSEALED; you may now run uninstall"}

		case "lock":
			_ = odyMgr.CancelAllRelaxations()
			stNow := odyMgr.State()
			ctrl.SetMode(stNow.NetMode)
			syncWFPForMode(stNow.NetMode)
			if stNow.NetMode == store.ModeNormal || stNow.NetMode == store.ModeRecovering || stNow.NetMode == store.ModeLimp {
				_ = guard.SyncHostsSection("", rulesDB.UserBlocks, true)
				_ = guard.SyncProxyBypassForMixedPlatforms(true)
				_ = guard.ApplyBrowserPolicies(true, stNow.LockBrowserProxy)
			}
			return ipc.Response{OK: true, Message: "all relaxation timers cancelled; system SEALED"}

		case "pause-2h":
			if req.Code == "" {
				return ipc.Response{OK: false, Error: "emergency code required"}
			}
			rec, err := recovery.LoadRecord("")
			if err != nil {
				return ipc.Response{OK: false, Error: err.Error()}
			}
			ok, wait, verErr := recovery.VerifyCode(&rec, req.Code, time.Now().UTC())
			_ = recovery.SaveRecord(rec, "")
			if verErr != nil && wait > 0 {
				return ipc.Response{OK: false, Error: fmt.Sprintf("rate limited; wait %s", wait.Round(time.Second))}
			}
			if !ok {
				return ipc.Response{OK: false, Error: "invalid emergency code"}
			}
			// Single-use emergency code consumed on pause
			_ = os.Remove(recovery.RecoveryFilePath)
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, recovery.RecoveryRegPath)
			_ = odyMgr.UpdateState(func(s *store.PersistentState) {
				s.NetMode = store.ModeMaintenance
				s.PauseRemainingNs = odysseus.EmergencyPauseNs
			})
			ctrl.SetMode(store.ModeMaintenance)
			syncWFPForMode(store.ModeMaintenance)
			_ = guard.SyncHostsSection("", nil, false)
			_ = guard.SyncProxyBypassForMixedPlatforms(false)
			_ = guard.ApplyBrowserPolicies(false, false)
			_ = guard.HardenServiceDACL(guard.ServiceCore, true)
			_ = guard.HardenServiceDACL(guard.ServiceSentinel, true)
			return ipc.Response{OK: true, Message: "2h maintenance pause active (emergency code consumed)"}

		default:
			return ipc.Response{OK: false, Error: "unknown command"}
		}
	})
	go func() { _ = ctlSrv.Serve(ctx) }()

	mu.Lock()
	initMode := ctrl.Mode()
	syncWFPForMode(initMode)
	mu.Unlock()
	if initMode == store.ModeNormal || initMode == store.ModeRecovering || initMode == store.ModeLimp {
		_ = guard.SyncHostsSection("", rulesDB.UserBlocks, true)
		_ = guard.SyncProxyBypassForMixedPlatforms(true)
		_ = guard.ApplyBrowserPolicies(true, st.LockBrowserProxy)
	} else if initMode == store.ModeObserve {
		_ = guard.HardenServiceDACL(guard.ServiceCore, true)
		_ = guard.HardenServiceDACL(guard.ServiceSentinel, true)
	}

	t1s := time.NewTicker(1 * time.Second)
	t30s := time.NewTicker(30 * time.Second)
	t60s := time.NewTicker(60 * time.Second)
	defer t1s.Stop()
	defer t30s.Stop()
	defer t60s.Stop()

	proxySyncTick := 0

	for {
		select {
		case <-ctx.Done():
			if gateWFP != nil {
				_ = gateWFP.Close()
			}
			if limpDynamicWFP != nil {
				_ = limpDynamicWFP.Close()
			}
			return

		case <-t1s.C:
			mu.Lock()
			mode := ctrl.Mode()
			syncWFPForMode(mode)

			if mode == store.ModeNormal || mode == store.ModeRecovering {
				if time.Since(lastCorePing) > 3*time.Second {
					integrityOK := verifyAndRepairAssets()
					crashes := failover.ReadRecentCrashRecords(ss.dataDir, time.Now().UTC().Add(-failover.CrashWindow))
					newMode := ctrl.HandleHeartbeatLost(time.Now().UTC(), crashes, integrityOK)
					if newMode != mode {
						_ = odyMgr.UpdateState(func(s *store.PersistentState) {
							s.NetMode = newMode
							s.LimpHistory = ctrl.LimpHistory()
						})
						syncWFPForMode(newMode)
						mode = newMode
					}
					_ = guard.StartServiceByName(guard.ServiceCore)
				}
			} else if mode == store.ModeLimp {
				if ctrl.ShouldStartCanary(time.Now().UTC()) {
					_ = guard.StartServiceByName(guard.ServiceCore)
				}
			}
			mu.Unlock()

			proxySyncTick++
			if proxySyncTick%3 == 0 && (mode == store.ModeNormal || mode == store.ModeRecovering || mode == store.ModeLimp) {
				_ = guard.SyncProxyBypassForMixedPlatforms(true)
			}

		case <-t30s.C:
			mode := ctrl.Mode()
			if mode == store.ModeNormal || mode == store.ModeRecovering || mode == store.ModeLimp {
				rep := prober.RunRound(ctx)
				mu.Lock()
				newMode := ctrl.ProcessProbe(time.Now().UTC(), rep)
				if newMode != mode {
					_ = odyMgr.UpdateState(func(s *store.PersistentState) {
						s.NetMode = newMode
						s.LimpHistory = ctrl.LimpHistory()
					})
					syncWFPForMode(newMode)
				}
				mu.Unlock()
			}

		case <-t60s.C:
			odyMgr.Tick(ctx)
			mu.Lock()
			// Process matured 30m tunnel additions & 24h appeals (monotonic clock!)
			now := time.Now().UTC()
			changedRules := false
			_ = odyMgr.UpdateState(func(s *store.PersistentState) {
				var remTunnels []store.PendingTunnelAdd
				for _, pt := range s.PendingTunnels {
					if pt.RemainingNs <= 0 {
						s.TrustedApps = append(s.TrustedApps, store.TrustedApp{
							Name:     filepath.Base(pt.ExePath),
							ExePath:  pt.ExePath,
							SHA256:   pt.SHA256,
							Enrolled: now,
						})
					} else {
						remTunnels = append(remTunnels, pt)
					}
				}
				s.PendingTunnels = remTunnels

				var remAppeals []store.PendingAppeal
				for _, pa := range s.PendingAppeals {
					if pa.RemainingNs <= 0 {
						rulesDB.Appeals = append(rulesDB.Appeals, pa.Domain)
						changedRules = true
					} else {
						remAppeals = append(remAppeals, pa)
					}
				}
				s.PendingAppeals = remAppeals
			})
			if changedRules {
				_ = stMgr.SaveRules(rulesDB)
				classifier.UpdateDynamic(rulesDB.UserBlocks, rulesDB.SyncDomains, rulesDB.Appeals)
			}

			curSt := odyMgr.State()
			if curSt.NetMode == store.ModeNormal && ctrl.Mode() == store.ModeMaintenance {
				// Maintenance pause expired -> auto re-seal (§7.2, §8.2)
				ctrl.SetMode(store.ModeNormal)
				syncWFPForMode(store.ModeNormal)
			}

			verifyAndRepairAssets()
			enforceDefense := curSt.NetMode == store.ModeNormal || curSt.NetMode == store.ModeRecovering || curSt.NetMode == store.ModeLimp
			_ = guard.SyncHostsSection("", rulesDB.UserBlocks, enforceDefense)
			_ = guard.SyncProxyBypassForMixedPlatforms(enforceDefense)
			_ = guard.ApplyBrowserPolicies(enforceDefense, curSt.LockBrowserProxy)
			if enforceDefense && curSt.UnsealState != store.UnsealUnsealed {
				_ = guard.HardenServiceDACL(guard.ServiceCore, false)
				_ = guard.HardenServiceDACL(guard.ServiceSentinel, false)
			} else if curSt.NetMode == store.ModeObserve || curSt.UnsealState == store.UnsealUnsealed || curSt.NetMode == store.ModeMaintenance {
				_ = guard.HardenServiceDACL(guard.ServiceCore, true)
				_ = guard.HardenServiceDACL(guard.ServiceSentinel, true)
			}
			mu.Unlock()
		}
	}
}

func sha256OfFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// enrollCompanionTunnelsInObserve discovers missing DefaultTrustedTunnelNames (e.g. happd.exe,
// tun2proxy-bin.exe) inside already-enrolled tunnel directories while still in OBSERVE mode.
// Never runs in NORMAL/LIMP/RECOVERING modes.
func enrollCompanionTunnelsInObserve(odyMgr *odysseus.Manager) {
	st := odyMgr.State()
	if st.NetMode != store.ModeObserve {
		return
	}

	knownNames := make(map[string]bool, len(lists.DefaultTrustedTunnelNames))
	for _, n := range lists.DefaultTrustedTunnelNames {
		knownNames[strings.ToLower(n)] = true
	}

	enrolledPaths := make(map[string]bool, len(st.TrustedApps))
	dirSet := make(map[string]bool)
	for _, a := range st.TrustedApps {
		enrolledPaths[strings.ToLower(a.ExePath)] = true
		d := filepath.Dir(a.ExePath)
		dirSet[d] = true
		parent := filepath.Dir(d)
		if parent != "" && parent != d && parent != `C:\Program Files` && parent != `C:\Program Files (x86)` {
			dirSet[parent] = true
		}
	}
	happDir := `C:\Program Files\FlyFrogLLC\Happ`
	if info, err := os.Stat(happDir); err == nil && info.IsDir() {
		dirSet[happDir] = true
	}

	// Expand each candidate directory to its immediate subdirectories as well.
	scanDirs := make(map[string]bool)
	for d := range dirSet {
		scanDirs[d] = true
		if entries, err := os.ReadDir(d); err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					scanDirs[filepath.Join(d, ent.Name())] = true
				}
			}
		}
	}

	var additions []store.TrustedApp
	now := time.Now().UTC()
	for d := range scanDirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			lowName := strings.ToLower(ent.Name())
			if !knownNames[lowName] {
				continue
			}
			full := filepath.Join(d, ent.Name())
			lowFull := strings.ToLower(full)
			if enrolledPaths[lowFull] {
				continue
			}
			sum, err := sha256OfFile(full)
			if err != nil {
				continue
			}
			enrolledPaths[lowFull] = true
			additions = append(additions, store.TrustedApp{
				Name:     ent.Name(),
				ExePath:  full,
				SHA256:   sum,
				Enrolled: now,
			})
		}
	}

	if len(additions) > 0 {
		_ = odyMgr.UpdateState(func(s *store.PersistentState) {
			if s.NetMode != store.ModeObserve {
				return
			}
			s.TrustedApps = append(s.TrustedApps, additions...)
		})
	}
}
