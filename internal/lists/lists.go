package lists

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
)

//go:embed nsfw_domains.txt.gz
var EmbeddedNSFWGzip []byte

// LoadEmbeddedNSFW decompresses the compiled-in ~497k NSFW domain dataset.
func LoadEmbeddedNSFW() []string {
	if len(EmbeddedNSFWGzip) == 0 {
		return nil
	}
	gz, err := gzip.NewReader(bytes.NewReader(EmbeddedNSFWGzip))
	if err != nil {
		return nil
	}
	defer gz.Close()

	out := make([]string, 0, 500000)
	sc := bufio.NewScanner(gz)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// Verdict represents the outcome of classifying a normalized domain or SNI.
type Verdict uint8

const (
	VerdictAllow Verdict = iota
	VerdictAllowProtected
	VerdictBlockCore
	VerdictBlockPlatform
	VerdictBlockUser
	VerdictBlockTLD
	VerdictBlockHeuristic
	VerdictBlockSync
	VerdictBlockECH
	VerdictBlockMalformed
	VerdictBlockMixedBypass
)

func (v Verdict) IsBlocked() bool {
	switch v {
	case VerdictBlockCore,
		VerdictBlockPlatform,
		VerdictBlockUser,
		VerdictBlockTLD,
		VerdictBlockHeuristic,
		VerdictBlockSync,
		VerdictBlockECH,
		VerdictBlockMalformed,
		VerdictBlockMixedBypass:
		return true
	default:
		return false
	}
}

func (v Verdict) IsAppealable() bool {
	return v == VerdictBlockHeuristic || v == VerdictBlockSync
}

func (v Verdict) String() string {
	switch v {
	case VerdictAllow:
		return "ALLOW"
	case VerdictAllowProtected:
		return "ALLOW_PROTECTED"
	case VerdictBlockCore:
		return "BLOCK_CORE"
	case VerdictBlockPlatform:
		return "BLOCK_PLATFORM"
	case VerdictBlockUser:
		return "BLOCK_USER"
	case VerdictBlockTLD:
		return "BLOCK_TLD"
	case VerdictBlockHeuristic:
		return "BLOCK_HEURISTIC"
	case VerdictBlockSync:
		return "BLOCK_SYNC"
	case VerdictBlockECH:
		return "BLOCK_ECH"
	case VerdictBlockMalformed:
		return "BLOCK_MALFORMED"
	case VerdictBlockMixedBypass:
		return "BLOCK_MIXED_BYPASS"
	default:
		return "UNKNOWN"
	}
}

// ProtectedAllowlist contains domains exempt from heuristics, synced lists,
// and DNS TYPE 65 stripping (§4.3). Explicit blocklists still take precedence.
var ProtectedAllowlist = []string{
	"youtube.com",
	"youtu.be",
	"youtube-nocookie.com",
	"googlevideo.com",
	"ytimg.com",
	"ggpht.com",
	"youtubei.googleapis.com",
	"google.com",
	"googleapis.com",
	"gstatic.com",
	"github.com",
	"githubusercontent.com",
	"microsoft.com",
	"windowsupdate.com",
	"msftconnecttest.com",
	"cloudflare.com",
}

// AdultTLDs are unconditionally blocked at the rightmost DNS label (§4.2).
var AdultTLDs = []string{
	"xxx",
	"porn",
	"sex",
	"adult",
	"sexy",
	"cam",
	"webcam",
	"onion",
}

// ECHOuterNames are known public ECH outer SNIs blocked per §3.7.
var ECHOuterNames = []string{
	"cloudflare-ech.com",
	"public.ech.cloudflare.com",
	"ech.cloudflare.com",
	"crypto.cloudflare.com",
	"defo.ie",
}

// CoreAdultDomains is the compiled-in permanent adult domain blocklist (§5.1).
var CoreAdultDomains = []string{
	// Major tube sites & CDNs
	"pornhub.com", "pornhub.org", "pornhubpremium.com", "phncdn.com", "phprcdn.com",
	"xvideos.com", "xvideos2.com", "xvideos3.com", "xvideos-cdn.com", "xvideos.es",
	"xnxx.com", "xnxx2.com", "xnxx3.com", "xnxx-cdn.com",
	"xhamster.com", "xhamster.desi", "xhamster.one", "xhamsterlive.com", "xhcdn.com", "xhpingcdn.com",
	"redtube.com", "redtube.net", "rdtcdn.com",
	"youporn.com", "youporngay.com", "ypncdn.com",
	"tube8.com", "xtube.com", "spankbang.com", "sb-cd.com",
	"eporner.com", "txxx.com", "upornia.com", "hclips.com", "voyeurhit.com",
	"beeg.com", "hqporner.com", "daftsex.com", "vporn.com", "porn.com",
	"porntrex.com", "yespornplease.com", "tnaflix.com", "empflix.com", "drtuber.com",
	"nuvid.com", "keezmovies.com", "extremetube.com", "porn300.com", "3movs.com",
	"4tube.com", "ixxx.com", "ok.xxx", "fuq.com", "sex.com", "pornmd.com",
	"thumbzilla.com", "youjizz.com", "jizzbunker.com", "pornoxo.com", "sunporno.com",
	"cliphunter.com", "anyporn.com", "gotporn.com", "pornhat.com", "pornone.com",
	"porndoe.com", "pornktube.com", "pornerbros.com", "porn555.com", "porn7.xxx",
	"vjav.com", "javhd.com", "missav.com", "missav.ws", "jable.tv", "supjav.com", "javbangers.com", "javmost.com",
	"ashemaletube.com", "trannytube.tv", "boyfriendtv.com",

	// Studios
	"brazzers.com", "brazzersnetwork.com", "realitykings.com", "bangbros.com",
	"naughtyamerica.com", "mofos.com", "blacked.com", "tushy.com", "vixen.com",
	"deeper.com", "slayed.com", "evilangel.com", "kink.com", "digitalplayground.com",
	"teamskeet.com", "nubiles-porn.com", "twistys.com", "babes.com", "wicked.com",
	"julesjordan.com", "metart.com", "sexart.com", "joymii.com", "hegre.com",

	// Cam & live sites
	"chaturbate.com", "mmcdn.com", "highwebmedia.com",
	"stripchat.com", "strpst.com", "doppiocdn.com",
	"bongacams.com", "bcicdn.com",
	"livejasmin.com", "dditscdn.com",
	"camsoda.com", "cam4.com", "myfreecams.com", "mfcimg.com",
	"flirt4free.com", "imlive.com", "streamate.com", "jerkmate.com", "xcams.com", "xlovecam.com",

	// Creator platforms
	"onlyfans.com", "ofcdn.net", "fansly.com", "fanslycdn.com",
	"manyvids.com", "loyalfans.com", "fancentro.com", "justfor.fans",
	"admireme.vip", "avnstars.com", "pocketstars.com", "unlockd.me",

	// Hentai, booru, furry
	"nhentai.net", "nhentai.to", "nhentai.xxx", "hanime.tv", "hentaihaven.xxx",
	"rule34.xxx", "rule34.paheal.net", "rule34.us", "rule34video.com",
	"e621.net", "e926.net", "furaffinity.net",
	"gelbooru.com", "danbooru.donmai.us", "safebooru.org", "sankakucomplex.com",
	"tsumino.com", "hitomi.la", "e-hentai.org", "exhentai.org", "fakku.net",
	"imhentai.xxx", "pururin.to", "simply-hentai.com", "hentai2read.com",
	"hentaigasm.com", "hentai.tv", "muchohentai.com", "ohentai.org",
	"luscious.net", "asmhentai.com", "9hentai.to", "hentaifox.com",

	// Leaks, aggregators, shock/NSFW media hosts
	"coomer.su", "coomer.party", "kemono.su", "kemono.party",
	"thothub.to", "thothub.tv", "thothub.ch", "fapello.com", "fapello.su",
	"erome.com", "scrolller.com", "imagefap.com", "motherless.com",
	"redgifs.com", "gifsauce.com", "efukt.com", "heavy-r.com",
	"bunkr.si", "bunkr.cr", "bunkr.is", "bunkr.sk", "bunkr.black",
	"cyberdrop.me", "simpcity.su", "f95zone.to", "leakedmodels.com",
	"nsfw.xxx", "dirtyship.com", "nudogram.com", "influencersgonewild.com",
	"literotica.com", "asstr.org", "nifty.org",

	// Escort & hookup directories
	"adultfriendfinder.com", "ashleymadison.com", "fling.com", "benaughty.com",
	"skipthegames.com", "listcrawler.eu", "tryst.link", "eros.com",
	"slixa.com", "leolist.cc", "megapersonals.eu", "bedpage.com",

	// ThePornDude directories, alt tubes, JAV, hentai/comics & forums
	"theporndude.com", "porndude.com", "porngeek.com", "tblop.com", "thebestfetishsites.com",
	"sxyprn.com", "sxyprn.net", "noodlemagazine.com", "anysex.com", "fapvid.com", "kaotic.com",
	"javguru.com", "jav.guru", "javcl.com", "av01.tv", "hpjav.tv", "netflav.com",
	"javgg.net", "javtrailers.com", "r18.com", "dmm.co.jp", "fanza.co.jp", "fc2.com",
	"nutaku.net", "ero-labs.com", "8muses.com", "multporn.net", "allporncomic.com",
	"hdporncomics.com", "readhentai.me", "sukebei.nyaa.si",
	"leakedzone.com", "nudostar.com", "nsfw247.to", "planetsuzy.org", "pornbb.org", "vipergirls.to",
	"yespornplease.sx", "watchporn.to", "fullporner.com", "goodporn.to", "trendyporn.com",
	"zbporn.com", "porndig.com", "pornhd.com", "pornhd3x.tv", "iceporncasting.net",

	// AI NSFW / Image / Chat / Undress platforms
	"civitai.red", "civitai.com", "pornpen.ai", "pornworks.ai", "porngen.art",
	"createporn.com", "make.porn", "soulgen.ai", "soulgen.net", "candy.ai",
	"crushon.ai", "spicychat.ai", "janitorai.com", "chub.ai", "kupid.ai",
	"dreamgf.ai", "seduced.ai", "unstable.ai", "promptchan.ai", "muah.ai",
	"ourdream.ai", "swipey.ai", "nectar.ai", "darlink.ai", "secrets.ai",
	"erogen.ai", "icegirls.ai", "girlfriendgpt.ai", "nudify.online", "undress.love",
	"undress.app", "clothoff.io", "deepnude.cc", "deep-nude.ai", "pornjoy.ai",
	"pornx.ai", "aihentai.co", "hentai.ai", "waifu.ai", "yodayo.com",
	"moescape.ai", "pixai.art", "tensor.art", "seaart.ai", "spicyai.com",
	"girlfriend.ai", "lusty.ai", "fap.ai", "nudiva.ai", "undressly.com", "xmode.ai",

	// In-browser VPNs
	"sec-tunnel.com",
}

// MixedPlatformSuffixes are routed through the local HTTPS path filter (127.0.22.44)
// so SFW subreddits/boards work while NSFW subforums are blocked, and Yandex Family Mode is enforced.
var MixedPlatformSuffixes = []string{
	"reddit.com",
	"4chan.org",
	"4channel.org",
	"4cdn.org",
	"yandex.com",
	"yandex.ru",
	"ya.ru",
	"yandex.com.tr",
	"yandex.uz",
	"yandex.kz",
	"yandex.by",
}

// MixedPlatformHosts are mapped to 127.0.22.44 in the hosts file when enforcing.
var MixedPlatformHosts = []string{
	"reddit.com",
	"www.reddit.com",
	"old.reddit.com",
	"sh.reddit.com",
	"new.reddit.com",
	"oauth.reddit.com",
	"gql.reddit.com",
	"gql-fed.reddit.com",
	"gateway.reddit.com",
	"4chan.org",
	"www.4chan.org",
	"boards.4chan.org",
	"4channel.org",
	"www.4channel.org",
	"boards.4channel.org",
	"a.4cdn.org",
	"i.4cdn.org",
	"s.4cdn.org",
	"is2.4chan.org",
	"yandex.com",
	"www.yandex.com",
	"images.yandex.com",
	"yandex.ru",
	"www.yandex.ru",
	"images.yandex.ru",
	"ya.ru",
	"www.ya.ru",
	"yandex.com.tr",
	"www.yandex.com.tr",
	"yandex.uz",
	"www.yandex.uz",
	"yandex.kz",
	"www.yandex.kz",
	"yandex.by",
	"www.yandex.by",
}

// PlatformDomains are adult-adjacent platforms blocked whole-domain permanently per §5.2.
var PlatformDomains = []string{
	// X / Twitter
	"x.com",
	"twitter.com",
	"t.co",
	"twimg.com",
	"twitpic.com",
	"xcancel.com",
	"twstalker.com",
	"sotwe.com",
	"nitter.net",
	"nitter.poast.org",
	"nitter.privacydev.net",
	"nitter.cz",
	"nitter.unixfox.eu",
	"nitter.lucabased.xyz",
	"nitter.fdn.fr",
	"nitter.1d4.us",
	"nitter.kavin.rocks",
	"nitter.moomoo.me",
	"nitter.it",
	"nitter.nl",

	// Unfiltered Reddit third-party mirrors/frontends remain blocked
	"safereddit.com",
	"reveddit.com",
	"redlib.catsarch.com",
	"redlib.perennialte.ch",
	"libreddit.kavin.rocks",
	"teddit.net",

	// 4chan archives
	"4plebs.org",
	"archived.moe",
	"desuarchive.org",
	"thebarchive.com",
	"archiveofsins.com",
	"b4k.co",
	"b4k.dev",
	"warosu.org",
	"fireden.net",

	// Other imageboards
	"8kun.top",
	"8chan.moe",
	"7chan.org",
	"2chan.net",
	"endchan.net",
	"kohlchan.net",
	"lainchan.org",

	// Tumblr & Pixiv
	"tumblr.com",
	"pixiv.net",
	"pximg.net",
}

// PlatformPrefixPatterns catch wildcard frontend subdomains like nitter.*, redlib.*, libreddit.*, teddit.* (§5.2).
var PlatformPrefixPatterns = []string{
	"nitter.",
	"redlib.",
	"libreddit.",
	"teddit.",
}

// HighConfidenceRoots are matched as substrings inside domain labels (§4.4).
var HighConfidenceRoots = []string{
	"pornhub", "xvideos", "xnxx", "xhamster", "redtube", "youporn",
	"spankbang", "eporner", "chaturbate", "stripchat", "bongacams",
	"livejasmin", "camsoda", "onlyfans", "fansly", "brazzers",
	"nhentai", "hanime", "rule34", "e621", "gelbooru", "danbooru",
	"motherless", "redgifs", "hentai", "porn", "xxx", "nsfw",
	"fapello", "thothub", "kemono", "coomer", "manyvids",
	"myfreecams", "streamate", "hqporner", "javhd", "missav",
	"simpcity", "youjizz", "tnaflix", "empflix", "cliphunter",
	"imagefap", "erome", "bunkr", "tube8", "daftsex",
	"nudify", "undress", "deepnude", "civitai", "porndude",
	"sxyprn", "javguru", "fapvid", "pornpen", "pornworks",
	"porngen", "pornjoy", "pornx", "erogen", "nudostar", "leakedzone",
}

// WeakTokens only trigger a block when >= 2 distinct tokens appear across non-excluded labels (§4.4).
var WeakTokens = []string{
	"sex", "cam", "nude", "nudes", "milf", "fap", "lewd",
	"boobs", "tits", "ass", "cock", "dick", "pussy", "slut",
	"whore", "erotic", "fetish", "bdsm", "escort", "hookup",
	"jav", "ecchi", "ahegao", "incest", "cuck", "gangbang",
	"creampie", "blowjob", "handjob", "threesome", "lesbian",
	"shemale", "femboy", "stripper", "webcam", "adult",
}

// HeuristicExclusions protect legitimate words against Scunthorpe-problem false positives (§4.4).
var HeuristicExclusions = []string{
	"essex", "sussex", "middlesex", "wessex", "scunthorpe",
	"analytics", "cockpit", "camera", "cambridge", "campus",
	"camper", "campaign", "document", "circumstance", "sextant",
	"sexton", "classic", "assessor", "assessment", "assist",
	"assistant", "asset", "associate", "assemble", "assembly",
	"compass", "pass", "passport", "passion", "cassette",
	"grass", "glass", "class", "mass", "bass", "brass",
	"peacock", "hancock", "hitchcock", "woodcock", "cocktail",
	"dickens", "dickinson", "benedict", "dictate", "dictionary",
	"predict", "verdict", "indicate", "vindicate", "javac",
	"javascript", "java", "camelcase", "camshaft", "campground",
	"encamp", "scam", "scammer", "unisex", "biomedical",
	"arsenal", "therapist", "penistone", "clitheroe",
}

// GoogleDomainsToSafeSearch lists Google search domains eligible for SafeSearch DNS rewrite (§5.5).
// Note: YouTube domains are NEVER included here.
var GoogleDomainsToSafeSearch = []string{
	"www.google.com",
	"google.com",
	"www.google.co.uk",
	"www.google.de",
	"www.google.fr",
	"www.google.ca",
	"www.google.com.au",
	"www.google.co.jp",
	"www.google.nl",
	"www.google.es",
	"www.google.it",
	"www.google.pl",
	"www.google.com.br",
	"www.google.com.tr",
	"www.google.ru",
	"www.google.co.in",
}

// VPNExtensionIDs are Chrome/Edge extension IDs blocked by policy (§3.7, §6.5).
var VPNExtensionIDs = []string{
	"majdfhpaihoncoakbjgbdhglocklcgno", // VeePN
	"bihmplhobchoageeokmgbdihknkjbknd", // Touch VPN
	"fcfhplploccackoneaefokcmbjfbkenj", // 1clickVPN
	"kpiecbcckbofpmkkkdibbllpinceiihk", // DotVPN
	"eppiocemhmnlbhjplcgkofciiegomcon", // Urban VPN
	"gkojfkhlekighikafcpjkiklfbnlmeio", // Hola VPN
	"omghfjlpggmjjaagoclmmobgdodcjboh", // Browsec VPN
	"edknjdjipfclhihpfdiljiccldkonchp", // SetupVPN
	"akeehkgglkemeokfepfmgmnhmjkplpjm", // ZenMate
	"jaoiokfbflccggdclgmbekcllebfcbko", // Windscribe
	"hnmpcagpplmpfojmgmnngilcnanddlhb", // Windscribe (alt)
	"oofgbpoabipfcfjapgnbbjjaenockbdp", // SetupVPN (alt)
	"gjknjjomckknofjidppipffbpoekiipm", // Betternet
	"poolkpbekobdlfplojkcmkefhdbghnkd", // Hotspot Shield
	"nlbejmccbhkncgokjcmghpfloaajcffj", // Hotspot Shield (alt)
	"fjoaledfpmneenckfbpdfhkmimnjocfa", // NordVPN
	"fgddmllnllkalaagkghckoinaemmogpe", // ExpressVPN
	"jplgfhpmjnbigmhklmmbgecoobifkmpa", // Proton VPN
	"ailoabdmgclmfmhdagmlohpjlbpffblp", // Surfshark
	"hoapmlpnialkmiejcbkojbangfbcfhhb", // CyberGhost
	"akkbkdbngnlnlclcbhdkphikphklfepg", // Private Internet Access
	"plaifkcmcbncbkfbnjdmfclhgkjcdlbo", // Mullvad helper
}

// DefaultTrustedTunnelNames are auto-enrolled at install only if present on disk (§3.6).
var DefaultTrustedTunnelNames = []string{
	"xray.exe",
	"xray-core.exe",
	"v2ray.exe",
	"sing-box.exe",
	"singbox.exe",
	"mihomo.exe",
	"mihomo-windows-amd64.exe",
	"clash.exe",
	"clash-verge.exe",
	"clash-nyanpasu.exe",
	"hysteria.exe",
	"hysteria2.exe",
	"tuic.exe",
	"tuic-client.exe",
	"hiddify.exe",
	"HiddifyCli.exe",
	"happ.exe",
	"happd.exe",
	"tun2proxy-bin.exe",
	"nekobox_core.exe",
	"nekoray_core.exe",
	"nekoray.exe",
	"nekobox.exe",
	"v2rayN.exe",
	"v2ray-core.exe",
	"Clash Verge.exe",
	"Clash.Meta.exe",
	"FlClash.exe",
	"FlClashCore.exe",
	"HiddifyNext.exe",
	"AmneziaVPN.exe",
	"AmneziaWG.exe",
	"tun2socks.exe",
	"Outline.exe",
	"tailscaled.exe",
	"ProtonVPN.exe",
	"ProtonVPNService.exe",
	"mullvad-daemon.exe",
	"psiphon.exe",
	"psiphon3.exe",
	"psiphon-tunnel-core.exe",
	"openvpn.exe",
	"OpenVPNConnect.exe",
	"wireguard.exe",
}
