package odysseus

import (
	"context"
	"testing"
	"time"
	"unsafe"

	"aegis/internal/store"
)

type fakeClock struct {
	monoNs   uint64
	wallUTC  time.Time
	netUTC   time.Time
	netValid bool
}

func (f *fakeClock) MonoNs() uint64     { return f.monoNs }
func (f *fakeClock) WallUTC() time.Time { return f.wallUTC }
func (f *fakeClock) FetchNetTime(ctx context.Context) (time.Time, bool) {
	return f.netUTC, f.netValid
}

func TestClockJumpGivesZeroCreditAndNetTimeWorks(t *testing.T) {
	mb := store.NewMemoryBackend()
	stMgr := store.NewManager(mb, []byte("seed"))
	fc := &fakeClock{
		monoNs:   1_000_000_000,
		wallUTC:  time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		netUTC:   time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		netValid: true,
	}

	om := NewManager(stMgr, fc)
	_ = om.Enforce()
	_ = om.ArmNow()
	om.Tick(context.Background())

	if err := om.RequestUnseal(); err != nil {
		t.Fatalf("RequestUnseal failed: %v", err)
	}

	// Jump Windows wall clock forward by 100 hours -> must give ZERO credit!
	fc.wallUTC = fc.wallUTC.Add(100 * time.Hour)
	om.Tick(context.Background())
	if st := om.State(); st.CooldownElapsedNs != 0 || st.UnsealState != store.UnsealCooldown {
		t.Fatalf("wall clock jump must give zero credit, got %+v", st)
	}

	// Advance monotonic clock by 24 hours -> credits 24 hours
	fc.monoNs += uint64(24 * time.Hour)
	om.Tick(context.Background())
	if st := om.State(); st.CooldownElapsedNs != int64(24*time.Hour) {
		t.Fatalf("expected 24h monotonic credit, got %v", time.Duration(st.CooldownElapsedNs))
	}

	// Simulate reboot without network time -> zero offline credit
	fc.netValid = false
	om2 := NewManager(stMgr, fc)
	om2.ReconcileAtBoot(context.Background())
	if st := om2.State(); st.CooldownElapsedNs != int64(24*time.Hour) {
		t.Fatalf("offline reboot without net time must give zero credit, got %v", time.Duration(st.CooldownElapsedNs))
	}

	// Simulate verified network time +25h -> completes 48h cooldown and opens 2h confirm window
	fc.netValid = true
	fc.netUTC = fc.netUTC.Add(25 * time.Hour)
	om2.ReconcileAtBoot(context.Background())
	if st := om2.State(); st.UnsealState != store.UnsealConfirmWindow {
		t.Fatalf("expected CONFIRM_WINDOW after verified 49h, got %+v", st)
	}

	// `aegis lock` cancels everything instantly
	if err := om2.CancelAllRelaxations(); err != nil {
		t.Fatalf("CancelAllRelaxations failed: %v", err)
	}
	if st := om2.State(); st.UnsealState != store.UnsealSealed || st.CooldownElapsedNs != 0 {
		t.Fatalf("expected SEALED after lock, got %+v", st)
	}
}

func TestChallengeAntiPasteAndTypoReset(t *testing.T) {
	seg, err := GenerateSegment(100)
	if err != nil || len(seg) != 100 {
		t.Fatalf("GenerateSegment failed: %v len=%d", err, len(seg))
	}

	ev := &SegmentEvaluator{Target: "abc"}
	base := time.Now()
	if ev.Feed('a', base) != KeyAccepted {
		t.Fatal("expected first key accepted")
	}
	// Paste burst (<18ms) resets
	if ev.Feed('b', base.Add(5*time.Millisecond)) != KeyPasteReset {
		t.Fatal("expected paste reset for <18ms delta")
	}
	// Typo resets
	_ = ev.Feed('a', base.Add(100*time.Millisecond))
	if ev.Feed('z', base.Add(200*time.Millisecond)) != KeyTypoReset {
		t.Fatal("expected typo reset")
	}
	// Slow accurate typing succeeds
	_ = ev.Feed('a', base.Add(300*time.Millisecond))
	_ = ev.Feed('b', base.Add(400*time.Millisecond))
	if ev.Feed('c', base.Add(500*time.Millisecond)) != KeySegmentComplete {
		t.Fatal("expected segment completion")
	}
}

func TestMonotonicBurnInAndPendingTimersImmuneToClockRoll(t *testing.T) {
	mb := store.NewMemoryBackend()
	stMgr := store.NewManager(mb, []byte("seed"))
	fc := &fakeClock{
		monoNs:   1_000_000_000,
		wallUTC:  time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		netUTC:   time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		netValid: true,
	}

	om := NewManager(stMgr, fc)
	_ = om.Enforce()
	_ = om.UpdateState(func(s *store.PersistentState) {
		s.PendingTunnels = append(s.PendingTunnels, store.PendingTunnelAdd{
			ExePath:     `C:\xray.exe`,
			RemainingNs: int64(TunnelAddDelay),
		})
	})

	// Roll wall clock backwards by 30 days and forwards by 30 days -> must NOT advance timers
	fc.wallUTC = fc.wallUTC.Add(-30 * 24 * time.Hour)
	om.Tick(context.Background())
	if st := om.State(); st.BurnInArmed || st.PendingTunnels[0].RemainingNs != int64(TunnelAddDelay) {
		t.Fatalf("wall clock rollback altered monotonic timers: %+v", st)
	}

	// Advance monotonic clock by 30m -> tunnel matures, burn-in still unarmed
	fc.monoNs += uint64(TunnelAddDelay)
	om.Tick(context.Background())
	if st := om.State(); st.BurnInArmed || st.PendingTunnels[0].RemainingNs > 0 {
		t.Fatalf("expected tunnel to mature after 30m mono without arming burn-in, got %+v", st)
	}

	// Advance monotonic clock by 7 days -> burn-in auto-arms even if wall clock stayed behind
	fc.monoNs += uint64(BurnInDuration)
	om.Tick(context.Background())
	if !om.State().BurnInArmed {
		t.Fatal("expected burn-in to auto-arm after 7d monotonic elapsed")
	}
}

func makeKeyRecord(keyDown bool, repeat uint16, ch uint16) inputRecord {
	var rec inputRecord
	rec.EventType = 0x0001
	ke := (*keyEventRecord)(unsafe.Pointer(&rec.Event[0]))
	if keyDown {
		ke.KeyDown = 1
	}
	ke.RepeatCount = repeat
	ke.UnicodeChar = ch
	return rec
}

func TestParseConsoleBatchIgnoresShiftKeyUpAndMouse(t *testing.T) {
	// 1. Shift keydown + 'A' keydown + 'A' keyup + mouse event -> must return single 'A', repeat=1
	batch := []inputRecord{
		makeKeyRecord(true, 1, 0),    // Shift down (UnicodeChar=0)
		makeKeyRecord(true, 1, 'A'),  // 'A' down
		makeKeyRecord(false, 1, 'A'), // 'A' up
		{EventType: 0x0002},          // MOUSE_EVENT
	}
	ch, rep, ok := parseConsoleBatch(batch)
	if !ok || ch != 'A' || rep != 1 {
		t.Fatalf("expected ('A', 1, true), got (%q, %d, %v)", ch, rep, ok)
	}

	// 2. Two printable KeyDown events in one batch -> must flag burst/paste (repeat=2)
	pasteBatch := []inputRecord{
		makeKeyRecord(true, 1, 'A'),
		makeKeyRecord(true, 1, 'B'),
	}
	_, rep2, ok2 := parseConsoleBatch(pasteBatch)
	if !ok2 || rep2 != 2 {
		t.Fatalf("expected paste detection repeat=2 ok=true, got rep=%d ok=%v", rep2, ok2)
	}

	// 3. Only Shift + KeyUp + Backspace -> ignored (hasChar=false)
	ignoredBatch := []inputRecord{
		makeKeyRecord(true, 1, 0),
		makeKeyRecord(false, 1, 'x'),
		makeKeyRecord(true, 1, 8), // Backspace
	}
	if _, _, ok3 := parseConsoleBatch(ignoredBatch); ok3 {
		t.Fatal("expected batch with no printable keydown to return hasChar=false")
	}
}

func TestFullUnsealLifecycleBurnInAndArmed(t *testing.T) {
	mb := store.NewMemoryBackend()
	stMgr := store.NewManager(mb, []byte("unseal-lifecycle-seed"))
	fc := &fakeClock{
		monoNs:   10_000_000_000,
		wallUTC:  time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		netUTC:   time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		netValid: true,
	}

	om := NewManager(stMgr, fc)
	if st := om.State(); st.NetMode != store.ModeObserve {
		t.Fatalf("expected initial ModeObserve, got %v", st.NetMode)
	}

	// 1. Enforce -> ModeNormal, SEALED, burn-in unarmed
	if err := om.Enforce(); err != nil {
		t.Fatalf("Enforce failed: %v", err)
	}
	if st := om.State(); st.NetMode != store.ModeNormal || st.UnsealState != store.UnsealSealed || st.BurnInArmed {
		t.Fatalf("unexpected post-Enforce state: %+v", st)
	}

	// 2. RequestUnseal during burn-in -> 15m cooldown
	if err := om.RequestUnseal(); err != nil {
		t.Fatalf("RequestUnseal failed: %v", err)
	}
	if st := om.State(); st.UnsealState != store.UnsealCooldown || st.CooldownTargetNs != CooldownBurnInNs {
		t.Fatalf("expected CooldownBurnInNs (%d), got %+v", CooldownBurnInNs, st)
	}

	// 3. ConfirmUnseal BEFORE 15m must fail and remain in cooldown
	if om.ConfirmUnseal() {
		t.Fatal("ConfirmUnseal must fail before 15m cooldown completes")
	}
	if st := om.State(); st.UnsealState != store.UnsealCooldown {
		t.Fatalf("expected UnsealCooldown after premature confirm, got %+v", st)
	}

	// 4. Advance monotonic clock by 15m -> ConfirmWindow (2h) opens
	fc.monoNs += uint64(CooldownBurnInNs)
	om.Tick(context.Background())
	if st := om.State(); st.UnsealState != store.UnsealConfirmWindow || st.ConfirmRemainingNs != ConfirmWindowNs {
		t.Fatalf("expected UnsealConfirmWindow with 2h remaining, got %+v", st)
	}

	// 5. ConfirmUnseal succeeds -> UNSEALED + ModeMaintenance
	if !om.ConfirmUnseal() {
		t.Fatal("ConfirmUnseal should succeed inside 2h window")
	}
	if st := om.State(); st.UnsealState != store.UnsealUnsealed || st.NetMode != store.ModeMaintenance {
		t.Fatalf("expected UnsealUnsealed & ModeMaintenance, got %+v", st)
	}

	// 6. Re-enforce, wait 15m to ConfirmWindow, then let 2h+1m expire -> auto-reverts to SEALED
	if err := om.Enforce(); err != nil {
		t.Fatalf("second Enforce failed: %v", err)
	}
	if err := om.RequestUnseal(); err != nil {
		t.Fatalf("second RequestUnseal failed: %v", err)
	}
	fc.monoNs += uint64(CooldownBurnInNs)
	om.Tick(context.Background())
	if st := om.State(); st.UnsealState != store.UnsealConfirmWindow {
		t.Fatalf("expected UnsealConfirmWindow, got %+v", st)
	}
	fc.monoNs += uint64(ConfirmWindowNs) + uint64(time.Minute)
	om.Tick(context.Background())
	if st := om.State(); st.UnsealState != store.UnsealSealed || st.NetMode != store.ModeNormal {
		t.Fatalf("expected expired confirm window to revert to UnsealSealed, got %+v", st)
	}
	if om.ConfirmUnseal() {
		t.Fatal("ConfirmUnseal must fail after 2h window expired")
	}

	// 7. ArmNow -> RequestUnseal requires full 48h cooldown
	if err := om.ArmNow(); err != nil {
		t.Fatalf("ArmNow failed: %v", err)
	}
	if err := om.RequestUnseal(); err != nil {
		t.Fatalf("armed RequestUnseal failed: %v", err)
	}
	if st := om.State(); st.CooldownTargetNs != CooldownArmedNs {
		t.Fatalf("expected CooldownArmedNs (%d), got %d", CooldownArmedNs, st.CooldownTargetNs)
	}
	fc.monoNs += uint64(CooldownBurnInNs)
	om.Tick(context.Background())
	if st := om.State(); st.UnsealState != store.UnsealCooldown {
		t.Fatalf("15m must NOT open confirm window once armed, got %+v", st)
	}
	fc.monoNs += uint64(CooldownArmedNs - CooldownBurnInNs)
	om.Tick(context.Background())
	if st := om.State(); st.UnsealState != store.UnsealConfirmWindow {
		t.Fatalf("expected UnsealConfirmWindow after full 48h, got %+v", st)
	}
	if !om.ConfirmUnseal() {
		t.Fatal("armed ConfirmUnseal should succeed after 48h cooldown")
	}
	if st := om.State(); st.UnsealState != store.UnsealUnsealed || st.NetMode != store.ModeMaintenance {
		t.Fatalf("expected UnsealUnsealed & ModeMaintenance after armed confirm, got %+v", st)
	}
}

func TestFull500CharChallengeWithNoiseEvents(t *testing.T) {
	var prompt string
	for i := 0; i < 5; i++ {
		seg, err := GenerateSegment(SegmentLen)
		if err != nil {
			t.Fatalf("GenerateSegment(%d) failed: %v", i, err)
		}
		prompt += seg
	}
	if len(prompt) != 500 {
		t.Fatalf("expected 500-char prompt, got %d", len(prompt))
	}

	start := time.Now()
	cur := start
	for segIdx := 0; segIdx < 5; segIdx++ {
		target := prompt[segIdx*SegmentLen : (segIdx+1)*SegmentLen]
		ev := &SegmentEvaluator{Target: target}
		var completed bool
		for pos := 0; pos < len(target); pos++ {
			ch := uint16(target[pos])
			batch := []inputRecord{
				makeKeyRecord(true, 1, 0),    // Shift/modifier KeyDown
				makeKeyRecord(true, 1, ch),   // Actual typed key
				makeKeyRecord(false, 1, ch),  // KeyUp
				{EventType: 0x0002},          // Mouse event noise
			}
			gotChar, repeat, ok := parseConsoleBatch(batch)
			if !ok || repeat != 1 || gotChar != rune(ch) {
				t.Fatalf("seg %d pos %d: parseConsoleBatch returned (%q, %d, %v), want (%q, 1, true)", segIdx, pos, gotChar, repeat, ok, rune(ch))
			}
			cur = cur.Add(25 * time.Millisecond)
			out := ev.Feed(gotChar, cur)
			if pos < len(target)-1 && out != KeyAccepted {
				t.Fatalf("seg %d pos %d: expected KeyAccepted, got %v", segIdx, pos, out)
			}
			if pos == len(target)-1 {
				if out != KeySegmentComplete {
					t.Fatalf("seg %d last char: expected KeySegmentComplete, got %v", segIdx, out)
				}
				completed = true
			}
		}
		if !completed {
			t.Fatalf("seg %d did not complete", segIdx)
		}
	}

	minServerElapsed := time.Duration(len(prompt)) * 20 * time.Millisecond
	if cur.Sub(start) <= minServerElapsed {
		t.Fatalf("simulated challenge duration %v should exceed server minimum %v", cur.Sub(start), minServerElapsed)
	}
}
