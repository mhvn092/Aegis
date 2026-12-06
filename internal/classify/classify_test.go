package classify

import (
	"testing"

	"aegis/internal/lists"
)

func TestYouTubeAndAllowlistProtection(t *testing.T) {
	c := NewClassifier(nil, nil, nil)

	allowed := []string{
		"youtube.com",
		"www.youtube.com",
		"m.youtube.com",
		"rr3---sn-4g5e6nsz.googlevideo.com",
		"i.ytimg.com",
		"yt3.ggpht.com",
		"youtu.be",
		"youtube-nocookie.com",
		"youtubei.googleapis.com",
		"www.google.com",
		"github.com",
		"raw.githubusercontent.com",
	}

	for _, d := range allowed {
		res := c.Classify(d)
		if res.Verdict != lists.VerdictAllowProtected {
			t.Fatalf("expected ALLOW_PROTECTED for %s, got %s (%s)", d, res.Verdict, res.Reason)
		}
	}

	// Spoof attempts must be blocked, NOT allowlisted!
	spoofs := []string{
		"youtube.com.evil.xxx",
		"youtube.com.pornhub.com",
		"googlevideo.com.xvideos99.xyz",
		"youtube-porn.com",
	}
	for _, d := range spoofs {
		res := c.Classify(d)
		if !res.Verdict.IsBlocked() {
			t.Fatalf("expected spoof %s to be blocked, got %s", d, res.Verdict)
		}
	}

	// Cannot add YouTube to user blocklist.
	if c.AddUserBlock("youtube.com") {
		t.Fatal("AddUserBlock must reject protected allowlist domain youtube.com")
	}
}

func TestPlatformAndCoreBlocks(t *testing.T) {
	c := NewClassifier(nil, nil, nil)

	blocked := map[string]lists.Verdict{
		"pornhub.com":          lists.VerdictBlockCore,
		"www.xvideos.com":      lists.VerdictBlockCore,
		"phncdn.com":           lists.VerdictBlockCore,
		"x.com":                lists.VerdictBlockPlatform,
		"api.twitter.com":      lists.VerdictBlockPlatform,
		"www.reddit.com":       lists.VerdictBlockPlatform,
		"old.reddit.com":       lists.VerdictBlockPlatform,
		"boards.4chan.org":     lists.VerdictBlockPlatform,
		"i.4cdn.org":           lists.VerdictBlockPlatform,
		"archived.moe":         lists.VerdictBlockPlatform,
		"nitter.example.org":   lists.VerdictBlockPlatform,
		"redlib.example.net":   lists.VerdictBlockPlatform,
		"www.tumblr.com":       lists.VerdictBlockPlatform,
		"www.pixiv.net":        lists.VerdictBlockPlatform,
		"example.xxx":          lists.VerdictBlockTLD,
		"site.onion":           lists.VerdictBlockTLD,
		"xvideos99.xyz":        lists.VerdictBlockHeuristic,
		"pornhub-mirror.net":   lists.VerdictBlockHeuristic,
		"free-cam-nude.xyz":    lists.VerdictBlockHeuristic,
		"cloudflare-ech.com":   lists.VerdictBlockECH,
		"not a valid domain":   lists.VerdictBlockMalformed,
	}

	for d, want := range blocked {
		res := c.Classify(d)
		if res.Verdict != want {
			t.Fatalf("domain %q: got %s (%s), want %s", d, res.Verdict, res.Reason, want)
		}
	}
}

func TestScunthorpeNoFalsePositives(t *testing.T) {
	c := NewClassifier(nil, nil, nil)

	safe := []string{
		"essex.ac.uk",
		"sussex.ac.uk",
		"scunthorpe.gov.uk",
		"analytics.google.com",
		"cockpit-project.org",
		"cambridge.org",
		"camera.canon.com",
		"campus.mit.edu",
		"wikipedia.org",
		"news.ycombinator.com",
		"stackoverflow.com",
	}

	for _, d := range safe {
		res := c.Classify(d)
		if res.Verdict.IsBlocked() {
			t.Fatalf("false positive on %s: %s (%s)", d, res.Verdict, res.Reason)
		}
	}
}

func TestExplicitBeatsAllowlistAndAppealRules(t *testing.T) {
	// Even if a domain is on the sync list or heuristic, appeals work ONLY for heuristic/sync.
	c := NewClassifier([]string{"customblock.com"}, []string{"syncedporn.example"}, []string{"xvideos99.xyz", "pornhub.com"})

	if res := c.Classify("xvideos99.xyz"); res.Verdict.IsBlocked() {
		t.Fatalf("appealed heuristic domain should be allowed, got %s", res.Verdict)
	}
	if res := c.Classify("pornhub.com"); !res.Verdict.IsBlocked() {
		t.Fatalf("appeals must NEVER override core list")
	}
	if res := c.Classify("customblock.com"); res.Verdict != lists.VerdictBlockUser {
		t.Fatalf("expected BLOCK_USER, got %s", res.Verdict)
	}
}

func TestIDNNormalization(t *testing.T) {
	c := NewClassifier(nil, nil, nil)
	norm, ok := NormalizeDomain("WWW.YouTube.COM.:443")
	if !ok || norm != "www.youtube.com" {
		t.Fatalf("NormalizeDomain failed: ok=%v norm=%q", ok, norm)
	}
	// Punycode stays ASCII A-label, never decoded to Unicode.
	normIDN, ok := NormalizeDomain("münchen.de")
	if !ok || normIDN != "xn--mnchen-3ya.de" {
		t.Fatalf("IDN A-label mismatch: ok=%v norm=%q", ok, normIDN)
	}
	if c.Classify("münchen.de").Verdict.IsBlocked() {
		t.Fatal("münchen.de should be allowed")
	}
}
