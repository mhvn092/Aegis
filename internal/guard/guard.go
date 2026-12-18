package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"aegis/internal/lists"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	HostsBeginMarker = "# AEGIS BEGIN"
	HostsEndMarker   = "# AEGIS END"
	DefaultHostsPath = `C:\Windows\System32\drivers\etc\hosts`
)

var (
	advapi32                    = windows.NewLazySystemDLL("advapi32.dll")
	procSetKernelObjectSecurity = advapi32.NewProc("SetKernelObjectSecurity")
	procSetServiceObjectSec     = advapi32.NewProc("SetServiceObjectSecurity")
	procConvertStringSDToSDW    = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

	wininet                  = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

// NotifyProxySettingsChanged informs WinINet/browsers that Internet Settings (ProxyOverride) changed.
func NotifyProxySettingsChanged() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

const (
	DACL_SECURITY_INFORMATION = 0x00000004
)

// HardenCurrentProcessDACL sets a speed-bump DACL denying PROCESS_TERMINATE to Administrators/Users (§6.3).
func HardenCurrentProcessDACL() error {
	// SYSTEM full control; Deny PROCESS_TERMINATE (0x0001) + WRITE_DAC (0x00040000) to BA and WD; Allow query/synch to BA
	sddl := "D:(D;;0x00040001;;;BA)(D;;0x00040001;;;WD)(A;;GA;;;SY)(A;;0x00101400;;;BA)"
	pSDDL, err := windows.UTF16PtrFromString(sddl)
	if err != nil {
		return err
	}
	var sd uintptr
	r1, _, lastErr := procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(pSDDL)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r1 == 0 || sd == 0 {
		return fmt.Errorf("ConvertStringSD: %w", lastErr)
	}
	defer windows.LocalFree(windows.Handle(sd))

	hProc := windows.CurrentProcess()
	r2, _, lastErr2 := procSetKernelObjectSecurity.Call(uintptr(hProc), DACL_SECURITY_INFORMATION, sd)
	if r2 == 0 {
		return fmt.Errorf("SetKernelObjectSecurity: %w", lastErr2)
	}
	return nil
}

// HardenServiceDACL denies SERVICE_STOP, SERVICE_CHANGE_CONFIG, DELETE, WRITE_DAC to BA & WD (§6.3).
func HardenServiceDACL(serviceName string, allowStop bool) error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)

	pName, _ := windows.UTF16PtrFromString(serviceName)
	svc, err := windows.OpenService(scm, pName, windows.WRITE_DAC|windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(svc)

	// SYSTEM full; Built-in Admins query status/config only when locked
	sddl := "D:(D;;WPDCWO;;;BA)(D;;WPDCWO;;;WD)(A;;GA;;;SY)(A;;LCRPLORC;;;BA)"
	if allowStop {
		sddl = "D:(A;;GA;;;SY)(A;;GA;;;BA)"
	}
	pSDDL, _ := windows.UTF16PtrFromString(sddl)
	var sd uintptr
	r1, _, lastErr := procConvertStringSDToSDW.Call(uintptr(unsafe.Pointer(pSDDL)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r1 == 0 || sd == 0 {
		return lastErr
	}
	defer windows.LocalFree(windows.Handle(sd))

	r2, _, lastErr2 := procSetServiceObjectSec.Call(uintptr(svc), DACL_SECURITY_INFORMATION, sd)
	if r2 == 0 {
		return lastErr2
	}
	return nil
}

// LockBinaryReadOnly holds an open handle with FILE_SHARE_READ only so binaries can't be deleted/overwritten (§6.3).
func LockBinaryReadOnly(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return h, nil
}

func FileSHA256(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// RepairAssetIfCorrupt verifies expectedHash and restores payload bytes if modified (§6.2).
func RepairAssetIfCorrupt(path string, expected []byte) (repaired bool, err error) {
	if len(expected) == 0 {
		return false, nil
	}
	wantSum := sha256.Sum256(expected)
	cur, err := os.ReadFile(path)
	if err == nil {
		curSum := sha256.Sum256(cur)
		if bytes.Equal(curSum[:], wantSum[:]) {
			return false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return false, err
	}
	tmp := path + ".repair.tmp"
	if err := os.WriteFile(tmp, expected, 0755); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return false, err
	}
	return true, nil
}

// SyncHostsSection writes or repairs the delimited `# AEGIS BEGIN/END` section in hosts (§6.4).
func SyncHostsSection(hostsPath string, extraDomains []string, enable bool) error {
	if hostsPath == "" {
		hostsPath = DefaultHostsPath
	}
	raw, err := os.ReadFile(hostsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	cleaned := stripHostsSection(string(raw))
	if !enable {
		return os.WriteFile(hostsPath, []byte(cleaned), 0644)
	}

	seen := make(map[string]struct{})
	var lines []string
	lines = append(lines, HostsBeginMarker)

	// Mixed-platform hosts route to local HTTPS path filter (127.0.22.44)
	for _, d := range lists.MixedPlatformHosts {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		lines = append(lines, "127.0.22.44 "+d)
	}

	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			return
		}
		if _, ok := seen[d]; ok {
			return
		}
		seen[d] = struct{}{}
		lines = append(lines, "0.0.0.0 "+d)
		if !strings.HasPrefix(d, "www.") {
			lines = append(lines, "0.0.0.0 www."+d)
		}
	}
	for _, d := range lists.CoreAdultDomains {
		add(d)
	}
	for _, d := range lists.PlatformDomains {
		add(d)
	}
	for _, d := range extraDomains {
		add(d)
	}
	lines = append(lines, HostsEndMarker)

	block := strings.Join(lines, "\r\n") + "\r\n"
	out := strings.TrimRight(cleaned, "\r\n")
	if out != "" {
		out += "\r\n\r\n"
	}
	out += block
	return os.WriteFile(hostsPath, []byte(out), 0644)
}

func stripHostsSection(content string) string {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var out []string
	inBlock := false
	for _, l := range lines {
		trim := strings.TrimSpace(l)
		if trim == HostsBeginMarker {
			inBlock = true
			continue
		}
		if trim == HostsEndMarker {
			inBlock = false
			continue
		}
		if !inBlock {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\r\n")
}

// ApplyBrowserPolicies enforces §6.5 policies across Chrome, Edge, Brave, Opera, and Firefox.
// Explicitly sets ForceYouTubeRestrict=0 so YouTube is NEVER restricted (§1.1 R1, §5.5).
func ApplyBrowserPolicies(enable bool, lockProxy bool) error {
	chromiumPaths := []string{
		`SOFTWARE\Policies\Google\Chrome`,
		`SOFTWARE\Policies\Microsoft\Edge`,
		`SOFTWARE\Policies\BraveSoftware\Brave`,
		`SOFTWARE\Policies\Opera Software\Opera`,
	}

	for _, regPath := range chromiumPaths {
		if !enable {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, regPath+`\ExtensionInstallBlocklist`)
			if k, err := registry.OpenKey(registry.LOCAL_MACHINE, regPath, registry.SET_VALUE); err == nil {
				for _, val := range []string{"DnsOverHttpsMode", "EncryptedClientHelloEnabled", "QuicAllowed", "ForceGoogleSafeSearch", "ForceYouTubeRestrict", "ProxyMode", "EdgeShoppingAssistantEnabled"} {
					_ = k.DeleteValue(val)
				}
				_ = k.Close()
			}
			continue
		}

		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPath, registry.SET_VALUE)
		if err != nil {
			continue
		}
		_ = k.SetStringValue("DnsOverHttpsMode", "off")
		_ = k.SetDWordValue("EncryptedClientHelloEnabled", 0)
		_ = k.SetDWordValue("QuicAllowed", 0)
		_ = k.SetDWordValue("ForceGoogleSafeSearch", 1)
		_ = k.SetDWordValue("ForceYouTubeRestrict", 0) // R1: NEVER restrict YouTube!
		if strings.Contains(regPath, "Edge") {
			_ = k.SetDWordValue("ForceBingSafeSearch", 2) // Strict
			_ = k.SetDWordValue("EdgeSecureNetworkAllowed", 0)
		}
		if lockProxy {
			_ = k.SetStringValue("ProxyMode", "system")
		}
		_ = k.Close()

		// ExtensionInstallBlocklist for VPN/remote proxy extensions
		extKey, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPath+`\ExtensionInstallBlocklist`, registry.SET_VALUE)
		if err == nil {
			for i, extID := range lists.VPNExtensionIDs {
				_ = extKey.SetStringValue(fmt.Sprintf("%d", i+1), extID)
			}
			_ = extKey.Close()
		}
	}

	applyFirefoxPolicies(enable)
	return nil
}

func applyFirefoxPolicies(enable bool) {
	regPath := `SOFTWARE\Policies\Mozilla\Firefox`
	if !enable {
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, regPath+`\DNSOverHTTPS`)
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, regPath+`\Certificates`)
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, regPath)
	} else {
		if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPath+`\DNSOverHTTPS`, registry.SET_VALUE); err == nil {
			_ = k.SetDWordValue("Enabled", 0)
			_ = k.SetDWordValue("Locked", 1)
			_ = k.Close()
		}
		if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPath+`\Certificates`, registry.SET_VALUE); err == nil {
			_ = k.SetDWordValue("ImportEnterpriseRoots", 1)
			_ = k.Close()
		}
	}

	// Also manage policies.json if Firefox is installed
	ffDirs := []string{
		`C:\Program Files\Mozilla Firefox\distribution`,
		`C:\Program Files (x86)\Mozilla Firefox\distribution`,
	}
	for _, dir := range ffDirs {
		parent := filepath.Dir(dir)
		if _, err := os.Stat(parent); err != nil {
			continue
		}
		pFile := filepath.Join(dir, "policies.json")
		if !enable {
			_ = os.Remove(pFile)
			continue
		}
		_ = os.MkdirAll(dir, 0755)
		doc := map[string]any{
			"policies": map[string]any{
				"DNSOverHTTPS": map[string]any{
					"Enabled": false,
					"Locked":  true,
				},
				"Certificates": map[string]any{
					"ImportEnterpriseRoots": true,
				},
				"Preferences": map[string]any{
					"network.dns.echconfig.enabled": map[string]any{"Value": false, "Status": "locked"},
					"network.http.http3.enable":     map[string]any{"Value": false, "Status": "locked"},
				},
			},
		}
		if b, err := json.MarshalIndent(doc, "", "  "); err == nil {
			_ = os.WriteFile(pFile, b, 0644)
		}
	}
}

var mixedProxyBypassTokens = []string{
	"reddit.com", "*.reddit.com",
	"4chan.org", "*.4chan.org",
	"4channel.org", "*.4channel.org",
	"4cdn.org", "*.4cdn.org",
	"yandex.com", "*.yandex.com",
	"yandex.ru", "*.yandex.ru",
	"ya.ru", "*.ya.ru",
	"yandex.com.tr", "*.yandex.com.tr",
	"yandex.uz", "*.yandex.uz",
	"yandex.kz", "*.yandex.kz",
	"yandex.by", "*.yandex.by",
}

// SyncProxyBypassForMixedPlatforms adds/removes Reddit & 4chan from active user ProxyOverride
// lists so browsers route them directly to 127.0.22.44 instead of through an upstream loopback proxy.
func SyncProxyBypassForMixedPlatforms(enable bool) error {
	sids, err := registry.USERS.ReadSubKeyNames(0)
	if err != nil {
		return err
	}
	anyChanged := false
	for _, sid := range sids {
		if sid == ".DEFAULT" || len(sid) < 8 || strings.HasSuffix(sid, "_Classes") {
			continue
		}
		sub := sid + `\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
		k, err := registry.OpenKey(registry.USERS, sub, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			continue
		}
		cur, _, _ := k.GetStringValue("ProxyOverride")
		updated := updateProxyOverride(cur, enable)
		if updated != cur {
			if err := k.SetStringValue("ProxyOverride", updated); err == nil {
				anyChanged = true
			}
		}
		_ = k.Close()
	}
	if anyChanged {
		NotifyProxySettingsChanged()
	}
	return nil
}

func updateProxyOverride(cur string, enable bool) string {
	tokenSet := make(map[string]bool, len(mixedProxyBypassTokens))
	for _, tok := range mixedProxyBypassTokens {
		tokenSet[tok] = true
	}
	var kept []string
	seen := make(map[string]bool)
	hasLocal := false
	for _, part := range strings.Split(cur, ";") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		low := strings.ToLower(p)
		if tokenSet[low] {
			continue
		}
		if low == "<local>" {
			hasLocal = true
			continue
		}
		if !seen[low] {
			seen[low] = true
			kept = append(kept, p)
		}
	}
	if enable {
		for _, tok := range mixedProxyBypassTokens {
			if !seen[tok] {
				kept = append(kept, tok)
			}
		}
	}
	if hasLocal {
		kept = append(kept, "<local>")
	}
	return strings.Join(kept, ";")
}
