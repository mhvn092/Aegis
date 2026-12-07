package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
	"unsafe"

	"aegis/internal/flow"
	"aegis/internal/store"
	"golang.org/x/sys/windows"
)

const (
	PipeControl = `\\.\pipe\aegis-ctl`
	PipeHydra   = `\\.\pipe\aegis-hydra`
)

type Request struct {
	Command         string          `json:"command"`
	Domain          string          `json:"domain,omitempty"`
	ExePath         string          `json:"exe_path,omitempty"`
	Code            string          `json:"code,omitempty"`
	ChallengeID     string          `json:"challenge_id,omitempty"`
	ChallengeAnswer string          `json:"challenge_answer,omitempty"`
	Flag            bool            `json:"flag,omitempty"`
	Limit           int             `json:"limit,omitempty"`
	AllowedPackets  uint64          `json:"allowed_packets,omitempty"`
	BlockedPackets  uint64          `json:"blocked_packets,omitempty"`
	DriverFailed    bool            `json:"driver_failed,omitempty"`
	DriverError     string          `json:"driver_error,omitempty"`
	Logs            []flow.LogEntry `json:"logs,omitempty"`
}

type StatusPayload struct {
	NetMode          store.NetMode         `json:"net_mode"`
	UnsealState      store.UnsealState     `json:"unseal_state"`
	BurnInArmed      bool                  `json:"burn_in_armed"`
	BurnInRemaining  string                `json:"burn_in_remaining,omitempty"`
	CooldownRemain   string                `json:"cooldown_remain,omitempty"`
	ConfirmRemain    string                `json:"confirm_remain,omitempty"`
	PauseRemain      string                `json:"pause_remain,omitempty"`
	CoreAlive        bool                  `json:"core_alive"`
	AllowedPackets   uint64                `json:"allowed_packets"`
	BlockedPackets   uint64                `json:"blocked_packets"`
	TrustedApps      []store.TrustedApp    `json:"trusted_apps,omitempty"`
	PendingTunnels   int                   `json:"pending_tunnels"`
	PendingAppeals   int                   `json:"pending_appeals"`
	LimpHistory      []store.LimpEvent     `json:"limp_history,omitempty"`
	LastProbeOK      bool                  `json:"last_probe_ok"`
	LastProbeTime    string                `json:"last_probe_time,omitempty"`
	ProbeDetail      string                `json:"probe_detail,omitempty"`
	DriverError      string                `json:"driver_error,omitempty"`
}

type Response struct {
	OK              bool               `json:"ok"`
	Error           string             `json:"error,omitempty"`
	Message         string             `json:"message,omitempty"`
	ChallengeID     string             `json:"challenge_id,omitempty"`
	ChallengePrompt string             `json:"challenge_prompt,omitempty"`
	Status          *StatusPayload     `json:"status,omitempty"`
	Logs            []flow.LogEntry    `json:"logs,omitempty"`
	Verdict         string             `json:"verdict,omitempty"`
	Reason          string             `json:"reason,omitempty"`
	NetMode         store.NetMode      `json:"net_mode,omitempty"`
	Rules           *store.RulesDB     `json:"rules,omitempty"`
	TrustedApps     []store.TrustedApp `json:"trusted_apps,omitempty"`
}

const (
	pipeAccessDuplex       = 0x00000003
	pipeTypeByte           = 0x00000000
	pipeReadModeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeUnlimitedInstances = 255
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	advapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	procCreateNamedPipeW     = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe     = kernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe  = kernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW       = kernel32.NewProc("WaitNamedPipeW")
	procConvertStringSDToSDW = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

func createPipeInstance(name string, sddl string) (windows.Handle, error) {
	pName, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var sa windows.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	if sddl != "" {
		pSDDL, err := windows.UTF16PtrFromString(sddl)
		if err == nil {
			var sd uintptr
			r1, _, _ := procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(pSDDL)), 1, uintptr(unsafe.Pointer(&sd)), 0)
			if r1 != 0 && sd != 0 {
				sa.SecurityDescriptor = (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(sd))
				defer windows.LocalFree(windows.Handle(sd))
			}
		}
	}

	h, _, lastErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(pName)),
		pipeAccessDuplex,
		pipeTypeByte|pipeReadModeByte|pipeWait,
		pipeUnlimitedInstances,
		65536,
		65536,
		2000,
		uintptr(unsafe.Pointer(&sa)),
	)
	if h == uintptr(windows.InvalidHandle) || h == 0 {
		return windows.InvalidHandle, lastErr
	}
	return windows.Handle(h), nil
}

type Server struct {
	pipeName string
	sddl     string
	handler  func(Request) Response
	mu       sync.Mutex
	closed   bool
}

// NewServer creates a Windows named pipe JSON-line RPC server.
// If systemOnly is true, restricts pipe access to SYSTEM + Administrators.
func NewServer(pipeName string, systemOnly bool, handler func(Request) Response) *Server {
	sddl := "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"
	if systemOnly {
		sddl = "D:(A;;GA;;;SY)(A;;GA;;;BA)"
	}
	return &Server{pipeName: pipeName, sddl: sddl, handler: handler}
}

func (s *Server) Serve(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		h, err := createPipeInstance(s.pipeName, s.sddl)
		if err != nil {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		r1, _, lastErr := procConnectNamedPipe.Call(uintptr(h), 0)
		if r1 == 0 && lastErr != windows.ERROR_PIPE_CONNECTED {
			_ = windows.CloseHandle(h)
			continue
		}
		go s.handleConn(h)
	}
}

func (s *Server) handleConn(h windows.Handle) {
	f := os.NewFile(uintptr(h), s.pipeName)
	defer func() {
		_ = windows.FlushFileBuffers(h)
		_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
		_ = f.Close()
	}()
	rd := bufio.NewReader(f)
	line, err := rd.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	if len(line) == 0 {
		return
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		resp, _ := json.Marshal(Response{OK: false, Error: "invalid request json"})
		_, _ = f.Write(append(resp, '\n'))
		return
	}
	res := s.handler(req)
	out, _ := json.Marshal(res)
	_, _ = f.Write(append(out, '\n'))
}

func Call(pipeName string, req Request, timeout time.Duration) (Response, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	pName, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return Response{}, err
	}
	ms := uint32(timeout.Milliseconds())
	deadline := time.Now().Add(timeout)

	var h windows.Handle
	for {
		h, err = windows.CreateFile(
			pName,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			0,
			0,
		)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return Response{}, fmt.Errorf("connect pipe %s: %w", pipeName, err)
		}
		_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(pName)), uintptr(minUint32(ms, 500)))
		time.Sleep(50 * time.Millisecond)
	}

	f := os.NewFile(uintptr(h), pipeName)
	defer f.Close()

	payload, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := f.Write(append(payload, '\n')); err != nil {
		return Response{}, err
	}
	rd := bufio.NewReader(f)
	line, err := rd.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return Response{}, err
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}

func minUint32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}
