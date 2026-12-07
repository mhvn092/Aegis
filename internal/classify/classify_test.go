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
		"archived.moe":         lists.VerdictBlockPlatform,
		"4plebs.org":           lists.VerdictBlockPlatform,
		"nitter.example.org":   lists.VerdictBlockPlatform,
		"redlib.example.net":   lists.VerdictBlockPlatform,
		"www.tumblr.com":       lists.VerdictBlockPlatform,
		"www.pixiv.net":        lists.VerdictBlockPlatform,
		"civitai.red":          lists.VerdictBlockCore,
		"civitai.com":          lists.VerdictBlockCore,
		"candy.ai":             lists.VerdictBlockCore,
		"nudify.online":        lists.VerdictBlockCore,
		"tblop.com":            lists.VerdictBlockCore,
		"sxyprn.com":           lists.VerdictBlockCore,
		"jav.guru":             lists.VerdictBlockCore,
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

	// Reddit and 4chan are mixed-platform (handled by targeted HTTPS path filter, not whole-domain blocked)
	for _, mixed := range []string{"www.reddit.com", "old.reddit.com", "boards.4chan.org", "i.4cdn.org"} {
		if !c.IsMixedPlatform(mixed) {
			t.Fatalf("expected %s to be mixed platform", mixed)
		}
		if res := c.Classify(mixed); res.Verdict.IsBlocked() {
			t.Fatalf("mixed platform %s should not be whole-domain blocked, got %s", mixed, res.Verdict)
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

func TestThePornDudeAndNSFWAI197Benchmark(t *testing.T) {
	c := NewClassifier(nil, nil, nil)

	domains := []string{
		"theporndude.com", "porndude.com", "porngeek.com", "tblop.com", "thebestfetishsites.com",
		"pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "spankbang.com", "eporner.com", "hqporner.com", "beeg.com", "daftsex.com", "sxyprn.com", "sxyprn.net", "motherless.com", "youjizz.com", "youporn.com", "redtube.com", "tube8.com", "porntrex.com", "pornone.com", "txxx.com", "upornia.com", "fuq.com", "ixxx.com", "noodlemagazine.com", "vporn.com", "tnaflix.com", "empflix.com", "yespornplease.sx", "watchporn.to", "fullporner.com", "goodporn.to", "trendyporn.com", "zbporn.com", "anysex.com", "drtuber.com", "nuvid.com", "porndig.com", "pornktube.com", "thumbzilla.com", "sunporno.com", "fapvid.com", "veporn.com", "cliphunter.com", "pornhd.com", "pornhd3x.tv", "iceporncasting.net", "heavy-r.com", "efukt.com", "kaotic.com",
		"missav.com", "missav.ws", "missav.ai", "jable.tv", "javhd.com", "supjav.com", "javguru.com", "jav.guru", "javmost.com", "javbangers.com", "javcl.com", "javhd.today", "av01.tv", "hpjav.tv", "netflav.com", "javgg.net", "javtrailers.com", "r18.com", "dmm.co.jp", "fc2.com",
		"hanime.tv", "hentaihaven.xxx", "hentai.tv", "hentaigasm.com", "nhentai.net", "nhentai.to", "hitomi.la", "e-hentai.org", "exhentai.org", "tsumino.com", "fakku.net", "hentaifox.com", "imhentai.xxx", "asmhentai.com", "9hentai.to", "rule34.xxx", "rule34.paheal.net", "rule34video.com", "gelbooru.com", "danbooru.donmai.us", "e621.net", "sankakucomplex.com", "kemono.su", "coomer.su", "f95zone.to", "nutaku.net", "ero-labs.com", "luscious.net", "multporn.net", "allporncomic.com", "8muses.com", "hdporncomics.com", "readhentai.me", "hentai2read.com", "simply-hentai.com", "pururin.to", "sukebei.nyaa.si",
		"chaturbate.com", "stripchat.com", "bongacams.com", "livejasmin.com", "camsoda.com", "cam4.com", "myfreecams.com", "flirt4free.com", "streamate.com", "jerkmate.com", "onlyfans.com", "fansly.com", "manyvids.com", "loyalfans.com", "fancentro.com", "fapello.com", "thothub.to", "erome.com", "redgifs.com", "scrolller.com", "simpcity.su", "bunkr.si", "bunkr.cr", "bunkr.sk", "cyberdrop.me", "leakedzone.com", "nsfw247.to", "nudostar.com", "influencersgonewild.com", "dirtyship.com", "imagefap.com", "planetsuzy.org", "pornbb.org", "vipergirls.to",
		"civitai.red", "civitai.com", "pornpen.ai", "pornworks.ai", "porngen.art", "createporn.com", "make.porn", "soulgen.ai", "soulgen.net", "candy.ai", "crushon.ai", "spicychat.ai", "janitorai.com", "chub.ai", "venus.chub.ai", "kupid.ai", "dreamgf.ai", "seduced.ai", "unstable.ai", "promptchan.ai", "muah.ai", "ourdream.ai", "swipey.ai", "nectar.ai", "darlink.ai", "secrets.ai", "erogen.ai", "icegirls.ai", "girlfriendgpt.ai", "nudify.online", "undress.love", "undress.app", "clothoff.io", "deepnude.cc", "deep-nude.ai", "pornjoy.ai", "pornx.ai", "aihentai.co", "hentai.ai", "waifu.ai", "yodayo.com", "moescape.ai", "pixai.art", "tensor.art", "seaart.ai", "spicyai.com", "girlfriend.ai", "lusty.ai", "fap.ai", "nudiva.ai", "undressly.com", "xmode.ai",
	}

	for _, d := range domains {
		res := c.Classify(d)
		if !res.Verdict.IsBlocked() {
			t.Fatalf("expected %s to be blocked, got %s (%s)", d, res.Verdict, res.Reason)
		}
	}
	if res := c.Classify("itch.io"); res.Verdict.IsBlocked() {
		t.Fatalf("itch.io should remain allowed, got %s", res.Verdict)
	}
}
