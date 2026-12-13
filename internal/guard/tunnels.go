package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	"aegis/internal/lists"
	"aegis/internal/store"
)

// DiscoverTrustedTunnels scans standard install locations (including user profiles
// when invoked from LocalSystem services) for binaries matching DefaultTrustedTunnelNames.
func DiscoverTrustedTunnels(existing []store.TrustedApp) []store.TrustedApp {
	seen := make(map[string]bool, len(existing))
	for _, a := range existing {
		seen[strings.ToLower(a.ExePath)] = true
	}

	type searchRoot struct {
		path     string
		maxDepth int
	}
	roots := []searchRoot{
		{`C:\Program Files`, 4},
		{`C:\Program Files (x86)`, 4},
		{`C:\`, 2}, // portable installs such as C:\nekoray, C:\v2rayN
	}
	if appData := os.Getenv("LOCALAPPDATA"); appData != "" && !strings.Contains(strings.ToLower(appData), `system32\config\systemprofile`) {
		roots = append(roots, searchRoot{appData, 4})
	}
	if userProf := os.Getenv("USERPROFILE"); userProf != "" && !strings.Contains(strings.ToLower(userProf), `system32\config\systemprofile`) {
		roots = append(roots, searchRoot{filepath.Join(userProf, "scoop", "apps"), 4})
	}
	if entries, err := os.ReadDir(`C:\Users`); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			low := strings.ToLower(ent.Name())
			if low == "public" || low == "default" || low == "default user" || low == "all users" {
				continue
			}
			uDir := filepath.Join(`C:\Users`, ent.Name())
			roots = append(roots,
				searchRoot{filepath.Join(uDir, "AppData", "Local", "Programs"), 4},
				searchRoot{filepath.Join(uDir, "scoop", "apps"), 4},
			)
		}
	}

	want := make(map[string]bool, len(lists.DefaultTrustedTunnelNames))
	for _, n := range lists.DefaultTrustedTunnelNames {
		want[strings.ToLower(n)] = true
	}

	for _, r := range roots {
		info, err := os.Stat(r.path)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.WalkDir(r.path, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(r.path, path)
			depth := 0
			if rel != "." {
				depth = strings.Count(rel, string(os.PathSeparator)) + 1
			}
			if d.IsDir() {
				if depth > r.maxDepth {
					return filepath.SkipDir
				}
				if r.path == `C:\` && depth == 1 {
					lowDir := strings.ToLower(d.Name())
					if lowDir == "windows" || lowDir == "program files" || lowDir == "program files (x86)" ||
						lowDir == "users" || lowDir == "programdata" || lowDir == "$recycle.bin" || lowDir == "system volume information" {
						return filepath.SkipDir
					}
				}
				return nil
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
