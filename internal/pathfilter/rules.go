package pathfilter

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"
)

var nsfw4chanBoards = map[string]bool{
	"b": true, "gif": true, "s": true, "hc": true, "hm": true,
	"h": true, "e": true, "u": true, "d": true, "y": true,
	"t": true, "hr": true, "r": true, "aco": true, "soc": true,
	"trash": true, "bant": true,
}

// Curated explicit/NSFW subreddits blocked immediately at request time.
var nsfwSubreddits = map[string]bool{
	"nsfw": true, "nsfw_gifs": true, "nsfw2": true, "nsfw411": true,
	"gonewild": true, "realgirls": true, "gwcouples": true, "gonewildcurvy": true,
	"gonewildplus": true, "gonewildaudio": true, "gonewildstories": true,
	"porn": true, "pornvids": true, "porngifs": true, "porninfifteenseconds": true,
	"hentai": true, "hentaigifs": true, "rule34": true, "ecchi": true, "ahegao": true,
	"doujinshi": true, "westernhentai": true, "monstergirl": true,
	"boobs": true, "tits": true, "bigboobs": true, "bustypetite": true,
	"ass": true, "pawg": true, "asshole": true, "anal": true, "analgw": true,
	"milf": true, "milfs": true, "asianhotties": true, "asiansgonewild": true,
	"latinas": true, "petitegonewild": true, "collegesluts": true, "sluts": true,
	"blowjobs": true, "handjobs": true, "creampies": true, "cumsluts": true,
	"bdsm": true, "bondage": true, "fetish": true, "femdom": true, "cnc": true,
	"holdthemoan": true, "nsfwhardcore": true, "freeuse": true, "bimbo": true,
	"onlyfans": true, "onlyfansgirls101": true, "fansly": true, "leaks": true,
	"tiktoknsfw": true, "tiktokporn": true, "celebnsfw": true, "watchitfortheplot": true,
	"extramile": true, "onoff": true, "adorableporn": true, "legalteens": true,
	"thighhighs": true, "lingerie": true, "cosplaygirls": true, "nsfwcosplay": true,
	"femboy": true, "femboys": true, "shemale": true, "traps": true,
	"cuckold": true, "hotwife": true, "ratemycock": true, "cock": true,
	"dick": true, "pussy": true, "lesbians": true, "girlskissing": true,
	"sex": true, "jerkoff": true, "jerkofftocelebs": true, "fap": true, "nofap": false,
	"pornfree": false, "stopgaming": false,
}

// Safe "porn"-suffixed SFW photography/hobby subreddits.
var safeSubredditExclusions = map[string]bool{
	"earthporn": true, "foodporn": true, "cityporn": true, "spaceporn": true,
	"architectureporn": true, "designporn": true, "mapporn": true, "cableporn": true,
	"powerwashingporn": true, "abandonedporn": true, "carporn": true, "roomporn": true,
	"historyporn": true, "natureporn": true, "skyporn": true, "waterporn": true,
	"machineporn": true, "toolporn": true, "artporn": true, "bookporn": true,
	"movieporn": true, "exposureporn": true, "infraredporn": true, "humanporn": true,
	"animalporn": true, "winterporn": true, "autumnporn": true, "desertporn": true,
	"villageporn": true, "bridgeporn": true, "engineeringporn": true, "mechanicalgifs": true,
}

var redditNSFWSubstrings = []string{
	"nsfw", "gonewild", "porn", "hentai", "rule34", "onlyfans",
	"leaks", "boobs", "tits", "milf", "bdsm", "fetish", "ecchi",
	"ahegao", "creampie", "blowjob", "handjob", "threesome",
	"femboy", "shemale", "celebnsfw", "jerkoff", "camgirl",
	"cuck", "ratemycock", "pawg", "nsfwhardcore", "tiktoknsfw",
}

// IsBlocked4chanPath checks boards.4chan.org/<board>/..., i.4cdn.org/<board>/..., etc.
func IsBlocked4chanPath(reqPath string) (bool, string) {
	trimmed := strings.TrimPrefix(strings.ToLower(reqPath), "/")
	if trimmed == "" {
		return false, ""
	}
	parts := strings.SplitN(trimmed, "/", 2)
	board := parts[0]
	if nsfw4chanBoards[board] {
		return true, "4chan nsfw board /" + board + "/"
	}
	return false, ""
}

// IsBlockedRedditPath checks /over18, /r/<subname>, and NSFW search queries.
func IsBlockedRedditPath(reqPath, rawQuery string) (bool, string) {
	lowPath := strings.ToLower(reqPath)
	if strings.HasPrefix(lowPath, "/over18") {
		return true, "reddit over18 gate"
	}

	// Check search query flags like include_over_18=on or q=... nsfw:1
	if rawQuery != "" {
		vals, err := url.ParseQuery(rawQuery)
		if err == nil {
			q := strings.ToLower(vals.Get("q"))
			if strings.Contains(q, "nsfw:1") || strings.Contains(q, "nsfw:yes") {
				return true, "reddit nsfw search"
			}
		}
	}

	// Extract /r/<subreddit>
	parts := strings.Split(strings.TrimPrefix(lowPath, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "r" && parts[i+1] != "" {
			sub := parts[i+1]
			if blocked, known := nsfwSubreddits[sub]; known {
				if blocked {
					return true, "reddit nsfw subreddit /r/" + sub
				}
				return false, ""
			}
			if safeSubredditExclusions[sub] {
				return false, ""
			}
			for _, kw := range redditNSFWSubstrings {
				if strings.Contains(sub, kw) {
					return true, "reddit nsfw subreddit heuristic /r/" + sub
				}
			}
			break
		}
	}
	return false, ""
}

// SanitizeRedditRequest strips over18=1 cookies, disables include_over_18 in query params,
// and requests uncompressed responses so response over18 inspection is deterministic.
func SanitizeRedditRequest(req *http.Request) {
	if req == nil {
		return
	}
	// Strip over18=1 cookie
	if cookies := req.Cookies(); len(cookies) > 0 {
		req.Header.Del("Cookie")
		for _, ck := range cookies {
			if strings.EqualFold(ck.Name, "over18") {
				continue
			}
			req.AddCookie(ck)
		}
	}
	if req.URL.RawQuery != "" {
		vals := req.URL.Query()
		if vals.Has("include_over_18") {
			vals.Set("include_over_18", "off")
			req.URL.RawQuery = vals.Encode()
		}
	}
	// Allow http.Transport to handle gzip/identity transparently so ModifyResponse inspects decoded text.
	req.Header.Del("Accept-Encoding")
}

// SanitizeYandexRequest enforces Yandex Family Mode (fyandex=1) on search, images, and video
// requests so Incognito sessions without cookies cannot view unfiltered results.
func SanitizeYandexRequest(req *http.Request) {
	if req == nil || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return
	}
	host := strings.ToLower(req.Host)
	if idx := strings.IndexByte(host, ':'); idx >= 0 {
		host = host[:idx]
	}
	if strings.HasPrefix(host, "mail.") || strings.HasPrefix(host, "passport.") ||
		strings.HasPrefix(host, "id.") || strings.HasPrefix(host, "disk.") ||
		strings.HasPrefix(host, "music.") || strings.HasPrefix(host, "maps.") {
		return
	}
	lowPath := strings.ToLower(req.URL.Path)
	isSearchPath := lowPath == "" || lowPath == "/" ||
		strings.HasPrefix(lowPath, "/search") ||
		strings.HasPrefix(lowPath, "/images") ||
		strings.HasPrefix(lowPath, "/video") ||
		strings.HasPrefix(host, "images.")
	if !isSearchPath {
		return
	}
	vals := req.URL.Query()
	if vals.Get("fyandex") != "1" {
		vals.Set("fyandex", "1")
		req.URL.RawQuery = vals.Encode()
	}
}

// IsRedditNSFWResponse checks Reddit HTML/JSON responses for authoritative NSFW markers.
func IsRedditNSFWResponse(reqPath, contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	if !strings.Contains(ct, "text/html") && !strings.Contains(ct, "application/json") && !strings.Contains(ct, "text/javascript") {
		return false
	}
	lowPath := strings.ToLower(reqPath)

	// Always block explicit over18 interstitial HTML gates anywhere on Reddit
	interstitialMarkers := [][]byte{
		[]byte("nsfw-blocking-modal"),
		[]byte("over18-interstitial"),
		[]byte("xpromo-nsfw-blocking"),
		[]byte("subreddit-nsfw"),
		[]byte(`href="/over18`),
		[]byte(`name="rating" content="adult"`),
	}
	for _, m := range interstitialMarkers {
		if bytes.Contains(body, m) {
			return true
		}
	}

	// Only check per-entity over18 JSON/HTML flags when viewing a specific subreddit/user/thread
	// (avoid blocking frontpage /r/all or /r/popular if one listing item is tagged).
	if strings.HasPrefix(lowPath, "/r/all") || strings.HasPrefix(lowPath, "/r/popular") {
		return false
	}
	if strings.HasPrefix(lowPath, "/r/") || strings.HasPrefix(lowPath, "/user/") || strings.HasPrefix(lowPath, "/u/") || strings.Contains(lowPath, "/comments/") {
		entityMarkers := [][]byte{
			[]byte(`"over18":true`),
			[]byte(`"over18": true`),
			[]byte(`"over_18":true`),
			[]byte(`"over_18": true`),
			[]byte(`"isNsfw":true`),
			[]byte(`"isNsfw": true`),
			[]byte(`"is_nsfw":true`),
			[]byte(`"subreddit_nsfw":true`),
			[]byte(`is-nsfw="true"`),
			[]byte(`nsfw="true"`),
		}
		for _, m := range entityMarkers {
			if bytes.Contains(body, m) {
				return true
			}
		}
	}
	return false
}
