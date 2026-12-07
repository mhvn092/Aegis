package odysseus

import (
	"context"
	"net/http"
	"sync"
	"time"
	"unsafe"

	"aegis/internal/failover"
	"aegis/internal/store"
	"golang.org/x/sys/windows"
)

const (
	CooldownArmedNs      = int64(48 * time.Hour)
	CooldownBurnInNs     = int64(15 * time.Minute)
	BurnInDuration       = 7 * 24 * time.Hour
	ConfirmWindowNs      = int64(2 * time.Hour)
	EmergencyPauseNs     = int64(2 * time.Hour)
	TunnelAddDelay       = 30 * time.Minute
	AppealDelay          = 24 * time.Hour
	NetTimeMaxSkew       = 2 * time.Minute
	RequiredNetTimeHosts = 3
)

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procQueryUnbiasedInterruptTime = kernel32.NewProc("QueryUnbiasedInterruptTime")
)

// QueryUnbiasedInterruptTimeNs returns Windows unbiased monotonic interrupt time in nanoseconds.
// Stops during sleep/shutdown and is unaffected by system wall-clock changes (§8.1).
func QueryUnbiasedInterruptTimeNs() uint64 {
	var ticks100ns uint64
	r1, _, _ := procQueryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&ticks100ns)))
	if r1 == 0 {
		return uint64(time.Now().UnixNano())
	}
	return ticks100ns * 100
}

type ClockSource interface {
	MonoNs() uint64
	WallUTC() time.Time
	FetchNetTime(ctx context.Context) (time.Time, bool)
}

type RealClock struct{}

func (RealClock) MonoNs() uint64     { return QueryUnbiasedInterruptTimeNs() }
func (RealClock) WallUTC() time.Time { return time.Now().UTC() }

// FetchNetTime reads HTTPS Date headers from >= 3 protected allowlist hosts and verifies they agree within 2 min (§8.1).
func (RealClock) FetchNetTime(ctx context.Context) (time.Time, bool) {
	hosts := []string{
		"https://www.google.com/generate_204",
		"https://www.microsoft.com/",
		"https://cp.cloudflare.com/",
		"https://www.youtube.com/generate_204",
	}
	tr := &http.Transport{DisableKeepAlives: true}
	if proxyURL := failover.DetectSystemLoopbackProxy(); proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	var times []time.Time
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, u := range hosts {
		wg.Add(1)
		go func(urlStr string) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, http.MethodHead, urlStr, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_ = resp.Body.Close()
			if dateStr := resp.Header.Get("Date"); dateStr != "" {
				if t, err := http.ParseTime(dateStr); err == nil {
					mu.Lock()
					times = append(times, t.UTC())
					mu.Unlock()
				}
			}
		}(u)
	}
	wg.Wait()

	if len(times) < RequiredNetTimeHosts {
		return time.Time{}, false
	}

	// Verify at least 3 readings agree within 2 minutes.
	minT, maxT := times[0], times[0]
	for _, t := range times[1:] {
		if t.Before(minT) {
			minT = t
		}
		if t.After(maxT) {
			maxT = t
		}
	}
	if maxT.Sub(minT) > NetTimeMaxSkew {
		// Check pairwise consensus of 3
		for i := range times {
			agree := 0
			for j := range times {
				diff := times[j].Sub(times[i])
				if diff < 0 {
					diff = -diff
				}
				if diff <= NetTimeMaxSkew {
					agree++
				}
			}
			if agree >= RequiredNetTimeHosts {
				return times[i], true
			}
		}
		return time.Time{}, false
	}
	return times[len(times)/2], true
}

// Manager implements the §8 & §10 Odysseus unseal state machine & trustworthy clock.
type Manager struct {
	mu               sync.Mutex
	store            *store.Manager
	clock            ClockSource
	state            store.PersistentState
	bootID           uint64
	lastNetRefreshAt time.Time
}

func NewManager(stMgr *store.Manager, clock ClockSource) *Manager {
	if clock == nil {
		clock = RealClock{}
	}
	st, ok := stMgr.LoadState()
	bootID := uint64(time.Now().UnixNano()) ^ clock.MonoNs()
	if !ok {
		_ = stMgr.SealState(st)
	}
	m := &Manager{
		store:  stMgr,
		clock:  clock,
		state:  st,
		bootID: bootID,
	}
	// Initialize monotonic baseline if unset
	if m.state.LastCheckpointMonoNs == 0 {
		m.state.LastCheckpointMonoNs = clock.MonoNs()
		m.state.LastBootSessionID = bootID
	}
	return m
}

func (m *Manager) State() store.PersistentState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Manager) UpdateState(fn func(st *store.PersistentState)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.state)
	return m.store.SealState(m.state)
}

func (m *Manager) IsArmedLocked() bool {
	if m.state.BurnInArmed {
		return true
	}
	if m.state.EnforcedAt.IsZero() {
		return false
	}
	return m.state.BurnInElapsedNs >= int64(BurnInDuration)
}

// ReconcileAtBoot credits offline time ONLY if verified by network time (§8.1).
func (m *Manager) ReconcileAtBoot(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()

	netUTC, ok := m.clock.FetchNetTime(ctx)
	if ok && !m.state.LastNetVerifiedUTC.IsZero() {
		delta := netUTC.Sub(m.state.LastNetVerifiedUTC)
		if delta > 0 {
			m.applyElapsedLocked(delta.Nanoseconds())
		}
	}
	if ok {
		m.state.LastNetVerifiedUTC = netUTC
	}
	m.state.LastCheckpointMonoNs = m.clock.MonoNs()
	m.state.LastBootSessionID = m.bootID
	_ = m.store.SealState(m.state)
}

// Tick advances active timers strictly using monotonic unbiased interrupt time (§8.1).
func (m *Manager) Tick(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()

	curMono := m.clock.MonoNs()
	var deltaNs int64
	if m.state.LastBootSessionID == m.bootID && curMono > m.state.LastCheckpointMonoNs {
		deltaNs = int64(curMono - m.state.LastCheckpointMonoNs)
	}
	m.state.LastCheckpointMonoNs = curMono
	m.state.LastBootSessionID = m.bootID

	if deltaNs > 0 {
		m.applyElapsedLocked(deltaNs)
	}

	// Refresh network verified timestamp at most once every 30 minutes when online
	if m.lastNetRefreshAt.IsZero() || time.Since(m.lastNetRefreshAt) >= 30*time.Minute {
		if netUTC, ok := m.clock.FetchNetTime(ctx); ok {
			m.state.LastNetVerifiedUTC = netUTC
			m.lastNetRefreshAt = time.Now()
		}
	}

	// Auto-arm after 7-day burn-in (monotonic + verified offline delta)
	if !m.state.BurnInArmed && !m.state.EnforcedAt.IsZero() && m.state.BurnInElapsedNs >= int64(BurnInDuration) {
		m.state.BurnInArmed = true
	}

	_ = m.store.SealState(m.state)
}

func (m *Manager) applyElapsedLocked(deltaNs int64) {
	switch m.state.UnsealState {
	case store.UnsealCooldown:
		m.state.CooldownElapsedNs += deltaNs
		if m.state.CooldownElapsedNs >= m.state.CooldownTargetNs {
			m.state.UnsealState = store.UnsealConfirmWindow
			m.state.ConfirmRemainingNs = ConfirmWindowNs
		}
	case store.UnsealConfirmWindow:
		m.state.ConfirmRemainingNs -= deltaNs
		if m.state.ConfirmRemainingNs <= 0 {
			// Confirm window expired -> auto re-seal (§10)
			m.state.UnsealState = store.UnsealSealed
			m.state.CooldownElapsedNs = 0
			m.state.CooldownTargetNs = 0
			m.state.ConfirmRemainingNs = 0
		}
	}

	if m.state.NetMode == store.ModeMaintenance && m.state.PauseRemainingNs > 0 {
		m.state.PauseRemainingNs -= deltaNs
		if m.state.PauseRemainingNs <= 0 {
			m.state.PauseRemainingNs = 0
			m.state.NetMode = store.ModeNormal
		}
	}

	if !m.state.EnforcedAt.IsZero() && !m.state.BurnInArmed {
		m.state.BurnInElapsedNs += deltaNs
		if m.state.BurnInElapsedNs >= int64(BurnInDuration) {
			m.state.BurnInArmed = true
		}
	}

	for i := range m.state.PendingTunnels {
		if m.state.PendingTunnels[i].RemainingNs > 0 {
			m.state.PendingTunnels[i].RemainingNs -= deltaNs
		}
	}
	for i := range m.state.PendingAppeals {
		if m.state.PendingAppeals[i].RemainingNs > 0 {
			m.state.PendingAppeals[i].RemainingNs -= deltaNs
		}
	}
}

func (m *Manager) RequestUnseal() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.UnsealState != store.UnsealSealed {
		return nil
	}
	target := CooldownBurnInNs
	if m.IsArmedLocked() {
		target = CooldownArmedNs
	}
	m.state.UnsealState = store.UnsealCooldown
	m.state.CooldownElapsedNs = 0
	m.state.CooldownTargetNs = target
	m.state.ConfirmRemainingNs = 0
	m.state.LastCheckpointMonoNs = m.clock.MonoNs()
	return m.store.SealState(m.state)
}

func (m *Manager) ConfirmUnseal() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.UnsealState != store.UnsealConfirmWindow {
		return false
	}
	m.state.UnsealState = store.UnsealUnsealed
	m.state.NetMode = store.ModeMaintenance
	m.state.ConfirmRemainingNs = 0
	_ = m.store.SealState(m.state)
	return true
}

// CancelAllRelaxations implements `aegis lock` — cancels every pending relaxation immediately (§8.2, §10).
func (m *Manager) CancelAllRelaxations() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.UnsealState = store.UnsealSealed
	m.state.CooldownElapsedNs = 0
	m.state.CooldownTargetNs = 0
	m.state.ConfirmRemainingNs = 0
	m.state.PauseRemainingNs = 0
	m.state.PendingTunnels = nil
	m.state.PendingAppeals = nil
	if m.state.NetMode == store.ModeMaintenance {
		m.state.NetMode = store.ModeNormal
	}
	return m.store.SealState(m.state)
}

func (m *Manager) ArmNow() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.BurnInArmed = true
	return m.store.SealState(m.state)
}

func (m *Manager) Enforce() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.EnforcedAt.IsZero() {
		m.state.EnforcedAt = m.clock.WallUTC()
	}
	m.state.NetMode = store.ModeNormal
	m.state.UnsealState = store.UnsealSealed
	m.state.CooldownElapsedNs = 0
	m.state.CooldownTargetNs = 0
	m.state.ConfirmRemainingNs = 0
	m.state.PauseRemainingNs = 0
	return m.store.SealState(m.state)
}
