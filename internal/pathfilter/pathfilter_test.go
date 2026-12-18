package pathfilter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"aegis/internal/classify"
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

func TestPathFilterEndToEndTLS(t *testing.T) {
	classifier := classify.NewClassifier(nil, nil, nil)
	ca, err := LoadOrCreateCA(t.TempDir(), classifier.IsMixedPlatform)
	if err != nil {
		t.Fatalf("LoadOrCreateCA failed: %v", err)
	}

	var blockedPathHits atomic.Int32
	var upstreamSawOver18Cookie atomic.Bool
	var upstreamSawSessionCookie atomic.Bool

	upLn, err := net.Listen("tcp", ListenIP+":0")
	if err != nil {
		t.Fatalf("listen mock upstream on %s:0 failed: %v", ListenIP, err)
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gif/", "/b/thread/123", "/r/gonewild", "/over18":
			blockedPathHits.Add(1)
			http.Error(w, "should never have reached upstream", http.StatusTeapot)
		case "/g/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("sfw tech board"))
		case "/r/golang":
			for _, ck := range r.Cookies() {
				if ck.Name == "over18" {
					upstreamSawOver18Cookie.Store(true)
				}
				if ck.Name == "session" && ck.Value == "ok" {
					upstreamSawSessionCookie.Store(true)
				}
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>sfw golang</html>"))
		case "/r/obscure_adult_sub":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"over18":true}}`))
		case "/r/obscure_redirect":
			w.Header().Set("Location", "https://www.reddit.com/over18?dest=%2Fr%2Fobscure_redirect")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	upstream.Listener = upLn
	upstream.StartTLS()
	defer upstream.Close()

	srv := NewServer(ca, classifier.IsMixedPlatform, nil)
	// Test-only mock upstream transport routing all upstream HTTPS dials to httptest TLS server.
	srv.SetUpstreamTransport(&http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test mock upstream cert only
	})

	tlsAddr, _, err := srv.StartOn(ListenIP+":0", ListenIP+":0")
	if err != nil {
		t.Fatalf("srv.StartOn failed: %v", err)
	}
	defer srv.Stop()

	caPEM, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatalf("read CA cert failed: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
			},
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	readResp := func(reqURL string, cookies ...*http.Cookie) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, reqURL, nil)
		if err != nil {
			return 0, "", err
		}
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), err
	}

	// 1. 4chan /gif/ -> 403
	if code, body, err := readResp("https://boards.4chan.org/gif/"); err != nil || code != http.StatusForbidden || !strings.Contains(body, "Blocked by Project AEGIS") {
		t.Fatalf("1. 4chan /gif/ expected 403 block page, got code=%d err=%v body=%q", code, err, body)
	}
	// 2. 4chan /b/thread/123 -> 403
	if code, body, err := readResp("https://boards.4chan.org/b/thread/123"); err != nil || code != http.StatusForbidden || !strings.Contains(body, "Blocked by Project AEGIS") {
		t.Fatalf("2. 4chan /b/thread/123 expected 403 block page, got code=%d err=%v body=%q", code, err, body)
	}
	// 3. 4chan /g/ -> 200
	if code, body, err := readResp("https://boards.4chan.org/g/"); err != nil || code != http.StatusOK || body != "sfw tech board" {
		t.Fatalf("3. 4chan /g/ expected 200 sfw tech board, got code=%d err=%v body=%q", code, err, body)
	}
	// 4. reddit /r/gonewild -> 403
	if code, body, err := readResp("https://www.reddit.com/r/gonewild"); err != nil || code != http.StatusForbidden || !strings.Contains(body, "Blocked by Project AEGIS") {
		t.Fatalf("4. reddit /r/gonewild expected 403, got code=%d err=%v body=%q", code, err, body)
	}
	// 5. reddit /over18 -> 403
	if code, body, err := readResp("https://www.reddit.com/over18?dest=%2Fr%2Fnsfw"); err != nil || code != http.StatusForbidden || !strings.Contains(body, "Blocked by Project AEGIS") {
		t.Fatalf("5. reddit /over18 expected 403, got code=%d err=%v body=%q", code, err, body)
	}
	// 6. reddit /r/obscure_adult_sub (over18:true JSON) -> 403
	if code, body, err := readResp("https://www.reddit.com/r/obscure_adult_sub"); err != nil || code != http.StatusForbidden || !strings.Contains(body, "Blocked by Project AEGIS") {
		t.Fatalf("6. reddit over18 JSON expected 403, got code=%d err=%v body=%q", code, err, body)
	}
	// 7. old.reddit.com /r/obscure_redirect (302 -> /over18) -> 403
	if code, body, err := readResp("https://old.reddit.com/r/obscure_redirect"); err != nil || code != http.StatusForbidden || !strings.Contains(body, "Blocked by Project AEGIS") {
		t.Fatalf("7. reddit 302 /over18 redirect expected 403, got code=%d err=%v body=%q", code, err, body)
	}
	// 8. reddit /r/golang with over18=1 & session=ok -> 200, over18 stripped
	if code, body, err := readResp("https://www.reddit.com/r/golang",
		&http.Cookie{Name: "over18", Value: "1"},
		&http.Cookie{Name: "session", Value: "ok"},
	); err != nil || code != http.StatusOK || body != "<html>sfw golang</html>" {
		t.Fatalf("8. reddit /r/golang expected 200, got code=%d err=%v body=%q", code, err, body)
	}
	if upstreamSawOver18Cookie.Load() {
		t.Fatal("upstream saw over18 cookie; expected SanitizeRedditRequest to strip it")
	}
	if !upstreamSawSessionCookie.Load() {
		t.Fatal("upstream did not receive preserved session=ok cookie")
	}
	if hits := blockedPathHits.Load(); hits != 0 {
		t.Fatalf("upstream received %d requests for statically blocked paths", hits)
	}
	// 9. youtube.com -> TLS handshake rejected by CA
	if _, _, err := readResp("https://www.youtube.com/"); err == nil {
		t.Fatal("9. expected YouTube TLS handshake to be rejected by pathfilter CA")
	}
	// 10. X-Aegis-Hop loop guard -> 508 Loop Detected immediately
	loopReq, _ := http.NewRequest(http.MethodGet, "https://www.reddit.com/r/golang", nil)
	loopReq.Header.Set("X-Aegis-Hop", "1")
	loopResp, err := client.Do(loopReq)
	if err != nil {
		t.Fatalf("10. expected 508 Loop Detected response, got err=%v", err)
	}
	_ = loopResp.Body.Close()
	if loopResp.StatusCode != http.StatusLoopDetected {
		t.Fatalf("10. expected status 508 Loop Detected, got %d", loopResp.StatusCode)
	}
}

func TestParseDNSAResponseSkipsLoopbackAndHandlesCNAME(t *testing.T) {
	q, err := buildDNSAQuery("www.reddit.com")
	if err != nil {
		t.Fatalf("buildDNSAQuery failed: %v", err)
	}
	resp := make([]byte, len(q))
	copy(resp, q)
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // standard response
	binary.BigEndian.PutUint16(resp[6:8], 3)      // ANCOUNT=3

	// Answer 1: CNAME (pointer 0xC0 0x0C, TYPE=5, CLASS=1, TTL=60, RDATA="\x01x\x00")
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x03, 0x01, 'x', 0x00)
	// Answer 2: Bogus loopback A record 127.0.22.44 (must be skipped!)
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 127, 0, 22, 44)
	// Answer 3: Public A record 151.101.1.140
	resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 151, 101, 1, 140)

	ip, err := parseDNSAResponse(resp)
	if err != nil {
		t.Fatalf("parseDNSAResponse failed: %v", err)
	}
	if ip.String() != "151.101.1.140" {
		t.Fatalf("expected 151.101.1.140, got %s", ip.String())
	}
}

func TestDialContextRefusesSelfDial(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir(), func(h string) bool { return h == "www.reddit.com" })
	if err != nil {
		t.Fatalf("LoadOrCreateCA failed: %v", err)
	}
	srv := NewServer(ca, func(h string) bool { return h == "www.reddit.com" }, nil)
	tr, ok := srv.proxy.Transport.(*http.Transport)
	if !ok || tr.DialContext == nil {
		t.Fatal("expected *http.Transport with DialContext")
	}
	if c, err := tr.DialContext(context.Background(), "tcp", ListenIP+":443"); err == nil {
		_ = c.Close()
		t.Fatal("expected DialContext to refuse self-dial to 127.0.22.44:443")
	}
}

func TestSanitizeYandexRequest(t *testing.T) {
	cases := []struct {
		url     string
		host    string
		method  string
		wantFy  string
		wantHas bool
	}{
		{"https://yandex.com/images/search?text=cats", "yandex.com", http.MethodGet, "1", true},
		{"https://yandex.com/images/search?text=cats&fyandex=0", "yandex.com", http.MethodGet, "1", true},
		{"https://yandex.ru/search/?text=news", "www.yandex.ru", http.MethodGet, "1", true},
		{"https://images.yandex.com/api/v1?q=test", "images.yandex.com", http.MethodGet, "1", true},
		{"https://mail.yandex.com/u2709/inbox", "mail.yandex.com", http.MethodGet, "", false},
		{"https://yandex.com/images/search?text=cats", "yandex.com", http.MethodPost, "", false},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(tc.method, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		SanitizeYandexRequest(req)
		vals := req.URL.Query()
		if tc.wantHas && vals.Get("fyandex") != tc.wantFy {
			t.Fatalf("%s (%s): expected fyandex=%q, got %q (raw=%s)", tc.url, tc.method, tc.wantFy, vals.Get("fyandex"), req.URL.RawQuery)
		}
		if !tc.wantHas && vals.Has("fyandex") {
			t.Fatalf("%s (%s): did not expect fyandex param, got %q", tc.url, tc.method, req.URL.RawQuery)
		}
	}
}
