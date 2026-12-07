package pathfilter

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"testing"
)

func Test4chanBoardFiltering(t *testing.T) {
	blockedPaths := []string{
		"/gif/",
		"/gif/thread/12345",
		"/b/",
		"/h/catalog",
		"/hc/123.webm",
		"/aco/",
		"/r/",
	}
	for _, p := range blockedPaths {
		if ok, _ := IsBlocked4chanPath(p); !ok {
			t.Fatalf("expected 4chan path %q to be blocked", p)
		}
	}

	allowedPaths := []string{
		"/",
		"/g/",
		"/g/catalog",
		"/fit/thread/999",
		"/v/",
		"/sci/",
		"/tv/",
	}
	for _, p := range allowedPaths {
		if ok, reason := IsBlocked4chanPath(p); ok {
			t.Fatalf("expected SFW 4chan path %q to be allowed, got %s", p, reason)
		}
	}
}

func TestRedditPathCookieAndResponseFiltering(t *testing.T) {
	blocked := []struct {
		path  string
		query string
	}{
		{"/over18", ""},
		{"/r/gonewild", ""},
		{"/r/nsfw/top/", ""},
		{"/r/OnlyFansGirls101/comments/abc", ""},
		{"/r/hentai", ""},
		{"/r/custom_porn_sub", ""},
		{"/search", "q=cats+nsfw:1"},
	}
	for _, tc := range blocked {
		if ok, _ := IsBlockedRedditPath(tc.path, tc.query); !ok {
			t.Fatalf("expected reddit path %q?%s to be blocked", tc.path, tc.query)
		}
	}

	allowed := []string{
		"/",
		"/r/golang",
		"/r/programming/comments/123/test",
		"/r/earthporn",
		"/r/foodporn",
		"/r/CityPorn",
		"/r/SpacePorn",
		"/r/nofap",
	}
	for _, p := range allowed {
		if ok, reason := IsBlockedRedditPath(p, ""); ok {
			t.Fatalf("expected SFW reddit path %q to be allowed, got %s", p, reason)
		}
	}

	// SanitizeRedditRequest strips over18=1 cookie & rewrites include_over_18
	req, _ := http.NewRequest("GET", "https://www.reddit.com/search?q=go&include_over_18=on", nil)
	req.AddCookie(&http.Cookie{Name: "over18", Value: "1"})
	req.AddCookie(&http.Cookie{Name: "session", Value: "abc"})
	SanitizeRedditRequest(req)
	for _, ck := range req.Cookies() {
		if ck.Name == "over18" {
			t.Fatal("over18 cookie should have been stripped")
		}
	}
	if vals, _ := url.ParseQuery(req.URL.RawQuery); vals.Get("include_over_18") != "off" {
		t.Fatalf("expected include_over_18=off, got %q", req.URL.RawQuery)
	}

	// Authoritative response markers
	if !IsRedditNSFWResponse("/r/unknown_sub", "application/json", []byte(`{"data":{"over18":true}}`)) {
		t.Fatal("expected over18:true response to block")
	}
	if IsRedditNSFWResponse("/r/all", "application/json", []byte(`{"data":{"over_18":true}}`)) {
		t.Fatal("/r/all frontpage should not block on single post flag")
	}
	if !IsRedditNSFWResponse("/r/all", "text/html", []byte(`<div class="nsfw-blocking-modal">`)) {
		t.Fatal("over18 interstitial modal must always block")
	}
}

func TestCAScopedStrictlyToMixedPlatforms(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir(), func(host string) bool {
		return host == "www.reddit.com" || host == "boards.4chan.org"
	})
	if err != nil {
		t.Fatalf("LoadOrCreateCA failed: %v", err)
	}

	if _, err := ca.GetCertificate(&tls.ClientHelloInfo{ServerName: "www.reddit.com"}); err != nil {
		t.Fatalf("expected cert for www.reddit.com: %v", err)
	}
	if _, err := ca.GetCertificate(&tls.ClientHelloInfo{ServerName: "boards.4chan.org"}); err != nil {
		t.Fatalf("expected cert for boards.4chan.org: %v", err)
	}
	for _, forbidden := range []string{"www.youtube.com", "github.com", "accounts.google.com"} {
		if _, err := ca.GetCertificate(&tls.ClientHelloInfo{ServerName: forbidden}); err == nil {
			t.Fatalf("CA MUST reject non-mixed host %s", forbidden)
		}
	}
}
