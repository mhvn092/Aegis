package guard

import (
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	ServiceCore     = "AegisCore"
	ServiceSentinel = "AegisSentinel"
	ServiceWinDivert = "WinDivert"
)

func StartServiceByName(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()

	st, err := s.Query()
	if err == nil && (st.State == svc.Running || st.State == svc.StartPending) {
		return nil
	}
	return s.Start()
}

func StopAndDeleteService(name string) error {
	_ = HardenServiceDACL(name, true)
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return s.Delete()
}

// ConfigureServiceRecovery configures SCM failure actions: restart 0s, 1s, 5s, reset 1 day (§6.2).
func ConfigureServiceRecovery(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()

	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 0},
		{Type: mgr.ServiceRestart, Delay: 1 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("SetRecoveryActions(%s): %w", name, err)
	}
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return nil
}

// EnsureWinDivertServiceEnabled repairs the WinDivert kernel driver service if disabled or repointed.
func EnsureWinDivertServiceEnabled(sysPath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceWinDivert)
	if err != nil {
		// Not registered yet; WinDivertOpen will register it automatically.
		return nil
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return err
	}
	var binPtr *uint16
	if sysPath != "" {
		wantKernelPath := `\??\` + sysPath
		if !strings.EqualFold(cfg.BinaryPathName, wantKernelPath) && !strings.EqualFold(cfg.BinaryPathName, sysPath) {
			binPtr, _ = windows.UTF16PtrFromString(wantKernelPath)
		}
	}
	startType := uint32(windows.SERVICE_NO_CHANGE)
	if cfg.StartType == mgr.StartDisabled {
		startType = windows.SERVICE_DEMAND_START
	}
	if startType != windows.SERVICE_NO_CHANGE || binPtr != nil {
		return windows.ChangeServiceConfig(
			s.Handle,
			windows.SERVICE_NO_CHANGE,
			startType,
			windows.SERVICE_NO_CHANGE,
			binPtr,
			nil, nil, nil, nil, nil, nil,
		)
	}
	return nil
}

// IsRunningAsService checks if current process was launched by SCM.
func IsRunningAsService() bool {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return false
	}
	return isSvc
}

var _ = windows.ERROR_SUCCESS
