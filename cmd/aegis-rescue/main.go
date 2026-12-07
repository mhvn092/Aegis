package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aegis/internal/guard"
	"aegis/internal/ipc"
	"aegis/internal/lists"
	"aegis/internal/pathfilter"
	"aegis/internal/recovery"
	"aegis/internal/store"
	"aegis/internal/wfp"
	"golang.org/x/sys/windows/registry"
)

func main() {
	action := flag.String("action", "", "pause or uninstall")
	codeFlag := flag.String("code", "", "emergency code (optional; prompts if empty)")
	initInstall := flag.Bool("init-install", false, "generate emergency code + auto-enroll installed VPN/proxy cores")
	flag.Parse()

	if *initInstall {
		runInitInstall()
		return
	}

	fmt.Println("=== Project AEGIS Standalone Rescue (Offline / Safe-Mode Capable) ===")
	rec, err := recovery.LoadRecord("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\nSee RECOVERY.md for manual Safe Mode removal.\n", err)
		os.Exit(1)
	}

	code := *codeFlag
	rd := bufio.NewReader(os.Stdin)
	if code == "" {
		fmt.Print("Enter Emergency Code (XXXXX-...): ")
		line, _ := rd.ReadString('\n')
		code = strings.TrimSpace(line)
	}

	ok, wait, err := recovery.VerifyCode(&rec, code, time.Now().UTC())
	_ = recovery.SaveRecord(rec, "")
	if err != nil && wait > 0 {
		fmt.Fprintf(os.Stderr, "Too many failed attempts. Wait %s and try again.\n", wait.Round(time.Second))
		os.Exit(1)
	}
	if !ok {
		fmt.Fprintln(os.Stderr, "Invalid emergency code.")
		os.Exit(1)
	}

	chosen := strings.ToLower(strings.TrimSpace(*action))
	if chosen == "" {
		fmt.Print("\nVerified! Choose action:\n  [1] Pause AEGIS for 2 hours (MAINTENANCE)\n  [2] Full uninstall\nChoice (1 or 2): ")
		line, _ := rd.ReadString('\n')
		switch strings.TrimSpace(line) {
		case "1", "pause":
			chosen = "pause"
		case "2", "uninstall":
			chosen = "uninstall"
		default:
			fmt.Fprintln(os.Stderr, "Aborted.")
			os.Exit(1)
		}
	}

	switch chosen {
	case "pause":
		// Prefer live Sentinel verification (which consumes the code on success).
		// Fall back to offline state seal + code wipe only when Sentinel isn't reachable.
		resp, err := ipc.Call(ipc.PipeControl, ipc.Request{Command: "pause-2h", Code: code}, 2*time.Second)
		if err != nil || !resp.OK {
			_ = os.Remove(recovery.RecoveryFilePath)
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, recovery.RecoveryRegPath)
			stMgr := store.NewManager(store.NewWindowsBackend(""), nil)
			st, _ := stMgr.LoadState()
			st.NetMode = store.ModeMaintenance
			st.PauseRemainingNs = int64(2 * time.Hour)
			_ = stMgr.SealState(st)
		}
		_ = wfp.RemoveAllAegisObjects()
		fmt.Println("AEGIS paused for 2 hours and WFP gate filters cleared. Re-sealing will generate a new emergency code.")

	case "uninstall":
		fmt.Println("Removing WFP filters, services, hosts entries, policies, and files...")
		_ = wfp.RemoveAllAegisObjects()
		_ = guard.StopAndDeleteService(guard.ServiceSentinel)
		_ = guard.StopAndDeleteService(guard.ServiceCore)
		_ = guard.StopAndDeleteService(guard.ServiceWinDivert)
		_ = guard.SyncHostsSection("", nil, false)
		_ = guard.SyncProxyBypassForMixedPlatforms(false)
		_ = guard.ApplyBrowserPolicies(false, false)
		_ = pathfilter.UninstallRootCA()
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, recovery.RecoveryRegPath)
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, store.RegBasePath)
		_ = os.RemoveAll(store.DefaultInstallDir)
		_ = os.RemoveAll(store.DefaultProgramDataDir)
		fmt.Println("Full AEGIS uninstall complete.")

	default:
		fmt.Fprintln(os.Stderr, "Unknown action; use 'pause' or 'uninstall'.")
		os.Exit(1)
	}
}

func runInitInstall() {
	fmt.Println("=== Project AEGIS Install Initialization ===")
	code, err := recovery.GenerateCode()
	if err != nil {
		fmt.Fprintf(os.Stderr, "GenerateCode failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("\nIMPORTANT: Write down or print this SINGLE-USE Emergency Code and give it to a trusted person:")
	fmt.Printf("\n    %s\n\n", code)
	fmt.Println("This code will NEVER be shown again. You must type it back now to confirm you saved it.")

	rd := bufio.NewReader(os.Stdin)
	for {
		fmt.Print("Confirm Emergency Code: ")
		typed, _ := rd.ReadString('\n')
		if recovery.NormalizeCode(typed) == recovery.NormalizeCode(code) {
			break
		}
		fmt.Println("Code did not match. Please try again.")
	}

	rec, err := recovery.HashCode(code)
	if err != nil {
		fmt.Fprintf(os.Stderr, "HashCode failed: %v\n", err)
		os.Exit(1)
	}
	if err := recovery.SaveRecord(rec, ""); err != nil {
		fmt.Fprintf(os.Stderr, "SaveRecord failed: %v\n", err)
		os.Exit(1)
	}

	// Auto-enroll present VPN / proxy tunnel cores (§3.6)
	stMgr := store.NewManager(store.NewWindowsBackend(""), nil)
	st, _ := stMgr.LoadState()
	st.TrustedApps = discoverTrustedTunnels(st.TrustedApps)
	if err := stMgr.SealState(st); err != nil {
		fmt.Fprintf(os.Stderr, "SealState failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Emergency code hashed & stored. Auto-enrolled %d trusted tunnel apps.\n", len(st.TrustedApps))
}

func discoverTrustedTunnels(existing []store.TrustedApp) []store.TrustedApp {
	seen := make(map[string]bool)
	for _, a := range existing {
		seen[strings.ToLower(a.ExePath)] = true
	}
	searchRoots := []string{
		`C:\Program Files`,
		`C:\Program Files (x86)`,
	}
	if appData := os.Getenv("LOCALAPPDATA"); appData != "" {
		searchRoots = append(searchRoots, appData)
	}
	if userProf := os.Getenv("USERPROFILE"); userProf != "" {
		searchRoots = append(searchRoots, filepath.Join(userProf, "scoop", "apps"))
	}

	want := make(map[string]bool)
	for _, n := range lists.DefaultTrustedTunnelNames {
		want[strings.ToLower(n)] = true
	}

	for _, root := range searchRoots {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			// Cap depth at 4 levels below root for fast install
			rel, _ := filepath.Rel(root, path)
			if strings.Count(rel, string(os.PathSeparator)) > 4 {
				return filepath.SkipDir
			}
			if want[strings.ToLower(d.Name())] {
				low := strings.ToLower(path)
				if !seen[low] {
					if b, err := os.ReadFile(path); err == nil {
						sum := sha256.Sum256(b)
						seen[low] = true
						existing = append(existing, store.TrustedApp{
							Name:     d.Name(),
							ExePath:  path,
							SHA256:   hex.EncodeToString(sum[:]),
							Enrolled: time.Now().UTC(),
						})
					}
				}
			}
			return nil
		})
	}
	return existing
}
