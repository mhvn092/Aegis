package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

const (
	DefaultProgramDataDir = `C:\ProgramData\Aegis`
	DefaultInstallDir     = `C:\Program Files\Aegis`
	StateFileName         = "state.seal"
	RulesFileName         = "rules.aegis"
	RegBasePath           = `SOFTWARE\Aegis`
)

type NetMode string

const (
	ModeObserve     NetMode = "OBSERVE"
	ModeNormal      NetMode = "NORMAL"
	ModeRecovering  NetMode = "RECOVERING"
	ModeLimp        NetMode = "LIMP"
	ModeMaintenance NetMode = "MAINTENANCE"
)

type UnsealState string

const (
	UnsealSealed        UnsealState = "SEALED"
	UnsealCooldown      UnsealState = "COOLDOWN"
	UnsealConfirmWindow UnsealState = "CONFIRM_WINDOW"
	UnsealUnsealed      UnsealState = "UNSEALED"
)

type PendingTunnelAdd struct {
	ExePath     string    `json:"exe_path"`
	SHA256      string    `json:"sha256"`
	RemainingNs int64     `json:"remaining_ns"`
	ReadyAtWall time.Time `json:"ready_at_wall,omitempty"`
}

type PendingAppeal struct {
	Domain      string    `json:"domain"`
	RemainingNs int64     `json:"remaining_ns"`
	ReadyAtWall time.Time `json:"ready_at_wall,omitempty"`
}

type TrustedApp struct {
	Name      string    `json:"name"`
	ExePath   string    `json:"exe_path"`
	SHA256    string    `json:"sha256"`
	Signer    string    `json:"signer,omitempty"`
	Enrolled  time.Time `json:"enrolled"`
}

type LimpEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Reason    string    `json:"reason"`
}

// PersistentState holds all sealed timers, network mode, and trusted tunnels (§7, §8, §10).
type PersistentState struct {
	Version              int                `json:"version"`
	NetMode              NetMode            `json:"net_mode"`
	UnsealState          UnsealState        `json:"unseal_state"`
	EnforcedAt           time.Time          `json:"enforced_at,omitempty"`
	BurnInElapsedNs      int64              `json:"burn_in_elapsed_ns"`
	BurnInArmed          bool               `json:"burn_in_armed"`
	LastCheckpointMonoNs uint64             `json:"last_checkpoint_mono_ns"`
	LastBootSessionID    uint64             `json:"last_boot_session_id"`
	LastNetVerifiedUTC   time.Time          `json:"last_net_verified_utc,omitempty"`
	CooldownElapsedNs    int64              `json:"cooldown_elapsed_ns"`
	CooldownTargetNs     int64              `json:"cooldown_target_ns"`
	ConfirmRemainingNs   int64              `json:"confirm_remaining_ns"`
	PauseRemainingNs     int64              `json:"pause_remaining_ns"`
	LimpHistory          []LimpEvent        `json:"limp_history,omitempty"`
	LimpHoldUntilMonoNs  uint64             `json:"limp_hold_until_mono_ns,omitempty"`
	TrustedApps          []TrustedApp       `json:"trusted_apps,omitempty"`
	PendingTunnels       []PendingTunnelAdd `json:"pending_tunnels,omitempty"`
	PendingAppeals       []PendingAppeal    `json:"pending_appeals,omitempty"`
	LockBrowserProxy     bool               `json:"lock_browser_proxy"`
}

func DefaultSealedState() PersistentState {
	return PersistentState{
		Version:     1,
		NetMode:     ModeObserve,
		UnsealState: UnsealSealed,
	}
}

// RulesDB holds append-only user blocks, heuristic appeals, and synced blocklist domains.
type RulesDB struct {
	Version     int      `json:"version"`
	UserBlocks  []string `json:"user_blocks,omitempty"`
	Appeals     []string `json:"appeals,omitempty"`
	SyncDomains []string `json:"sync_domains,omitempty"`
}

type Backend interface {
	ReadPrimary(name string) ([]byte, error)
	WritePrimary(name string, data []byte) error
	ReadMirror(name string) ([]byte, error)
	WriteMirror(name string, data []byte) error
}

// WindowsBackend stores primary sealed blobs on disk and mirrors them in HKLM\SOFTWARE\Aegis.
type WindowsBackend struct {
	Dir     string
	RegPath string
}

func NewWindowsBackend(dir string) *WindowsBackend {
	if dir == "" {
		dir = DefaultProgramDataDir
	}
	return &WindowsBackend{Dir: dir, RegPath: RegBasePath}
}

func (b *WindowsBackend) ReadPrimary(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(b.Dir, name))
}

func (b *WindowsBackend) WritePrimary(name string, data []byte) error {
	if err := os.MkdirAll(b.Dir, 0700); err != nil {
		return err
	}
	tmp := filepath.Join(b.Dir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(b.Dir, name))
}

func (b *WindowsBackend) ReadMirror(name string) ([]byte, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, b.RegPath, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	val, _, err := k.GetBinaryValue(name)
	return val, err
}

func (b *WindowsBackend) WriteMirror(name string, data []byte) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, b.RegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetBinaryValue(name, data)
}

// MemoryBackend provides deterministic in-memory storage for tests.
type MemoryBackend struct {
	mu      sync.Mutex
	primary map[string][]byte
	mirror  map[string][]byte
}

func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		primary: make(map[string][]byte),
		mirror:  make(map[string][]byte),
	}
}

func (m *MemoryBackend) ReadPrimary(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.primary[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

func (m *MemoryBackend) WritePrimary(name string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.primary[name] = append([]byte(nil), data...)
	return nil
}

func (m *MemoryBackend) ReadMirror(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.mirror[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

func (m *MemoryBackend) WriteMirror(name string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mirror[name] = append([]byte(nil), data...)
	return nil
}

type Manager struct {
	mu      sync.Mutex
	backend Backend
	encKey  [32]byte
	macKey  [32]byte
}

func NewManager(backend Backend, masterSeed []byte) *Manager {
	if len(masterSeed) == 0 {
		masterSeed = loadMachineSeed()
	}
	eh := sha256.Sum256(append([]byte("aegis-enc-v1:"), masterSeed...))
	mh := sha256.Sum256(append([]byte("aegis-mac-v1:"), masterSeed...))
	return &Manager{
		backend: backend,
		encKey:  eh,
		macKey:  mh,
	}
}

func loadMachineSeed() []byte {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		if guid, _, err := k.GetStringValue("MachineGuid"); err == nil && guid != "" {
			return []byte("aegis-machine:" + guid)
		}
	}
	return []byte("aegis-fallback-seed")
}

// SealState encrypts and HMAC-authenticates state, writing both primary and mirror.
func (m *Manager) SealState(st PersistentState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	blob, err := m.sealJSON(st)
	if err != nil {
		return err
	}
	errP := m.backend.WritePrimary(StateFileName, blob)
	errM := m.backend.WriteMirror(StateFileName, blob)
	if errP != nil && errM != nil {
		return errP
	}
	return nil
}

// LoadState reads primary and mirror. Per §8.1: missing, corrupt, or mismatched -> SEALED with timers reset.
func (m *Manager) LoadState() (PersistentState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	pBlob, errP := m.backend.ReadPrimary(StateFileName)
	mBlob, errM := m.backend.ReadMirror(StateFileName)

	var pState, mState PersistentState
	var pOK, mOK bool

	if errP == nil {
		if err := m.unsealJSON(pBlob, &pState); err == nil {
			pOK = true
		}
	}
	if errM == nil {
		if err := m.unsealJSON(mBlob, &mState); err == nil {
			mOK = true
		}
	}

	// Both missing or both invalid -> SEALED (fresh install or tampered).
	if !pOK && !mOK {
		return DefaultSealedState(), false
	}
	// If only one is valid (e.g. primary deleted from WinPE), tamper detected -> force SEALED and reset timers,
	// preserving non-relaxation fields like NetMode=NORMAL if previously enforced, and TrustedApps.
	if pOK != mOK {
		base := pState
		if !pOK {
			base = mState
		}
		return resetTimersToSealed(base), false
	}

	// Inconsistent state between primary and mirror -> SEALED with timers reset (§8.1).
	if pState.UnsealState != mState.UnsealState ||
		pState.CooldownElapsedNs != mState.CooldownElapsedNs ||
		pState.NetMode != mState.NetMode {
		return resetTimersToSealed(pState), false
	}

	return pState, true
}

func resetTimersToSealed(prev PersistentState) PersistentState {
	st := DefaultSealedState()
	if prev.NetMode == ModeNormal || prev.NetMode == ModeRecovering || prev.NetMode == ModeLimp {
		st.NetMode = ModeNormal
	} else {
		st.NetMode = prev.NetMode
	}
	st.EnforcedAt = prev.EnforcedAt
	st.BurnInArmed = prev.BurnInArmed
	st.TrustedApps = prev.TrustedApps
	st.LockBrowserProxy = prev.LockBrowserProxy
	st.LimpHistory = prev.LimpHistory
	return st
}

func (m *Manager) SaveRules(db RulesDB) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	blob, err := m.sealJSON(db)
	if err != nil {
		return err
	}
	errP := m.backend.WritePrimary(RulesFileName, blob)
	errM := m.backend.WriteMirror(RulesFileName, blob)
	if errP != nil && errM != nil {
		return errP
	}
	return nil
}

// LoadRules loads rules.aegis; if missing or corrupt, replays from mirror or returns empty DB (§4.6).
func (m *Manager) LoadRules() (RulesDB, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if pBlob, err := m.backend.ReadPrimary(RulesFileName); err == nil {
		var db RulesDB
		if err := m.unsealJSON(pBlob, &db); err == nil {
			return db, true
		}
	}
	if mBlob, err := m.backend.ReadMirror(RulesFileName); err == nil {
		var db RulesDB
		if err := m.unsealJSON(mBlob, &db); err == nil {
			// Heal primary from mirror
			_ = m.backend.WritePrimary(RulesFileName, mBlob)
			return db, true
		}
	}
	return RulesDB{Version: 1}, false
}

// Format: [4-byte magic "AEG1"][12-byte nonce][ciphertext+tag][32-byte HMAC-SHA256]
func (m *Manager) sealJSON(v any) ([]byte, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(m.encKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, []byte("AEG1"))

	out := make([]byte, 0, 4+len(nonce)+len(ct)+32)
	out = append(out, 'A', 'E', 'G', '1')
	out = append(out, nonce...)
	out = append(out, ct...)

	mac := hmac.New(sha256.New, m.macKey[:])
	mac.Write(out)
	out = mac.Sum(out)
	return out, nil
}

func (m *Manager) unsealJSON(blob []byte, out any) error {
	if len(blob) < 4+12+16+32 || string(blob[:4]) != "AEG1" {
		return errors.New("invalid sealed blob header")
	}
	payloadEnd := len(blob) - 32
	mac := hmac.New(sha256.New, m.macKey[:])
	mac.Write(blob[:payloadEnd])
	expected := mac.Sum(nil)
	if !hmac.Equal(blob[payloadEnd:], expected) {
		return errors.New("hmac verification failed")
	}

	block, err := aes.NewCipher(m.encKey[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonceSize := gcm.NonceSize()
	nonce := blob[4 : 4+nonceSize]
	ct := blob[4+nonceSize : payloadEnd]
	plain, err := gcm.Open(nil, nonce, ct, []byte("AEG1"))
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, out)
}

var _ = binary.BigEndian
