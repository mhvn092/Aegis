package pathfilter

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"aegis/internal/failover"
	"aegis/internal/proto"
)

const ListenIP = "127.0.22.44"

type EventFunc func(domain, path string, blocked bool, reason string)
type SocketTrackerFunc func(protoNum uint8, localAddr net.Addr, add bool)

type dnsCacheEntry struct {
	ip      net.IP
	expires time.Time
}

type Server struct {
	ca          *CA
	isMixed     func(string) bool
	onEvent     EventFunc
	mu          sync.Mutex
	trackSocket SocketTrackerFunc
	dnsCache    map[string]dnsCacheEntry
	srvTLS      *http.Server
	srvHTTP     *http.Server
	lnTLS       net.Listener
	lnHTTP      net.Listener
	proxy       *httputil.ReverseProxy
}

type trackedConn struct {
	net.Conn
	onClose func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return c.Conn.Close()
}

func (s *Server) SetSocketTracker(fn SocketTrackerFunc) {
	s.mu.Lock()
	s.trackSocket = fn
	s.mu.Unlock()
}

func (s *Server) SetUpstreamTransport(rt http.RoundTripper) {
	if rt != nil && s.proxy != nil {
		s.proxy.Transport = rt
	}
}

func (s *Server) wrapTrackedConn(protoNum uint8, c net.Conn) net.Conn {
	if c == nil {
		return nil
	}
	s.mu.Lock()
	fn := s.trackSocket
	s.mu.Unlock()
	if fn == nil {
		return c
	}
	localAddr := c.LocalAddr()
	fn(protoNum, localAddr, true)
	return &trackedConn{
		Conn: c,
		onClose: func() {
			fn(protoNum, localAddr, false)
		},
	}
}

func NewServer(ca *CA, isMixed func(string) bool, onEvent EventFunc) *Server {
	s := &Server{
		ca:       ca,
		isMixed:  isMixed,
		onEvent:  onEvent,
		dnsCache: make(map[string]dnsCacheEntry),
	}

	directDialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if host == ListenIP {
				return nil, fmt.Errorf("refusing self-dial to %s", address)
			}
			dialTarget := address
			if ip := net.ParseIP(host); ip == nil {
				resolved, err := s.resolvePublicIPv4(ctx, host)
				if err != nil {
					return nil, err
				}
				if resolved.IsLoopback() || resolved.IsUnspecified() {
					return nil, fmt.Errorf("refusing loopback resolution %s -> %s", host, resolved)
				}
				dialTarget = net.JoinHostPort(resolved.String(), port)
			}
			c, err := directDialer.DialContext(ctx, network, dialTarget)
			if err != nil {
				return nil, err
			}
			return s.wrapTrackedConn(proto.ProtoTCP, c), nil
		},
		Proxy: func(req *http.Request) (*url.URL, error) {
			return failover.DetectSystemLoopbackProxy(), nil
		},
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	}

	s.proxy = &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			host := pr.In.Host
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = host
			pr.Out.Host = host
			pr.Out.Header.Set("X-Aegis-Hop", "1")
			if isRedditHost(host) {
				SanitizeRedditRequest(pr.Out)
			} else if isYandexHost(host) {
				SanitizeYandexRequest(pr.Out)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp == nil || resp.Request == nil {
				return nil
			}
			host := resp.Request.Host
			if !isRedditHost(host) {
				return nil
			}
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				loc := strings.ToLower(resp.Header.Get("Location"))
				if strings.Contains(loc, "/over18") {
					if resp.Body != nil {
						_ = resp.Body.Close()
					}
					reason := "reddit over18 redirect blocked"
					s.emit(host, resp.Request.URL.Path, true, reason)
					blockHTML := formatBlockPage(host, resp.Request.URL.Path, reason)
					resp.StatusCode = http.StatusForbidden
					resp.Status = "403 Forbidden"
					resp.Header.Del("Location")
					resp.Header.Del("Content-Encoding")
					resp.Header.Del("Transfer-Encoding")
					resp.Header.Set("Content-Type", "text/html; charset=utf-8")
					resp.Header.Set("Content-Length", strconv.Itoa(len(blockHTML)))
					resp.ContentLength = int64(len(blockHTML))
					resp.Body = io.NopCloser(strings.NewReader(blockHTML))
					return nil
				}
			}
			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if !strings.Contains(ct, "text/html") && !strings.Contains(ct, "application/json") && !strings.Contains(ct, "text/javascript") {
				return nil
			}
			// Read up to 512 KB to inspect over18/isNsfw flags
			const maxInspect = 512 * 1024
			bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxInspect+1))
			if err != nil {
				return nil
			}
			origBody := resp.Body
			if len(bodyBytes) > maxInspect {
				// Restore full stream and allow
				resp.Body = struct {
					io.Reader
					io.Closer
				}{
					Reader: io.MultiReader(bytes.NewReader(bodyBytes), origBody),
					Closer: origBody,
				}
				return nil
			}
			_ = origBody.Close()

			inspectBytes := bodyBytes
			if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
				if gz, err := gzip.NewReader(bytes.NewReader(bodyBytes)); err == nil {
					if decoded, err := io.ReadAll(io.LimitReader(gz, 2*1024*1024)); err == nil {
						inspectBytes = decoded
					}
					_ = gz.Close()
				}
			}

			if IsRedditNSFWResponse(resp.Request.URL.Path, ct, inspectBytes) {
				s.emit(host, resp.Request.URL.Path, true, "reddit over18 response blocked")
				blockHTML := formatBlockPage(host, resp.Request.URL.Path, "reddit over18 response blocked")
				resp.StatusCode = http.StatusForbidden
				resp.Status = "403 Forbidden"
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Transfer-Encoding")
				resp.Header.Set("Content-Type", "text/html; charset=utf-8")
				resp.Header.Set("Content-Length", strconv.Itoa(len(blockHTML)))
				resp.ContentLength = int64(len(blockHTML))
				resp.Body = io.NopCloser(strings.NewReader(blockHTML))
				return nil
			}

			resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
			resp.ContentLength = int64(len(bodyBytes))
			if resp.Header.Get("Content-Length") != "" {
				resp.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "AEGIS upstream proxy error: "+err.Error(), http.StatusBadGateway)
		},
	}

	return s
}

func (s *Server) Start() error {
	_, _, err := s.StartOn(ListenIP+":443", ListenIP+":80")
	return err
}

func (s *Server) StartOn(tlsAddr, httpAddr string) (actualTLSAddr, actualHTTPAddr string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lnTLS != nil {
		var hAddr string
		if s.lnHTTP != nil {
			hAddr = s.lnHTTP.Addr().String()
		}
		return s.lnTLS.Addr().String(), hAddr, nil
	}

	tlsCfg := &tls.Config{
		GetCertificate: s.ca.GetCertificate,
		MinVersion:     tls.VersionTLS12,
	}
	lnTLS, err := tls.Listen("tcp", tlsAddr, tlsCfg)
	if err != nil {
		return "", "", fmt.Errorf("listen %s: %w", tlsAddr, err)
	}
	lnHTTP, err := net.Listen("tcp", httpAddr)
	if err != nil {
		_ = lnTLS.Close()
		return "", "", fmt.Errorf("listen %s: %w", httpAddr, err)
	}

	s.lnTLS = lnTLS
	s.lnHTTP = lnHTTP
	s.srvTLS = &http.Server{Handler: s}
	s.srvHTTP = &http.Server{Handler: s}

	go func() { _ = s.srvTLS.Serve(lnTLS) }()
	go func() { _ = s.srvHTTP.Serve(lnHTTP) }()
	return lnTLS.Addr().String(), lnHTTP.Addr().String(), nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srvTLS != nil {
		_ = s.srvTLS.Close()
		s.srvTLS = nil
	}
	if s.srvHTTP != nil {
		_ = s.srvHTTP.Close()
		s.srvHTTP = nil
	}
	s.lnTLS = nil
	s.lnHTTP = nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Aegis-Hop") != "" {
		http.Error(w, "AEGIS proxy loop detected", http.StatusLoopDetected)
		return
	}
	host := stripPort(r.Host)
	if s.isMixed == nil || !s.isMixed(host) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if is4chanHost(host) {
		if blocked, reason := IsBlocked4chanPath(r.URL.Path); blocked {
			s.emit(host, r.URL.Path, true, reason)
			writeBlockPage(w, host, r.URL.Path, reason)
			return
		}
		s.emit(host, r.URL.Path, false, "sfw 4chan board")
	} else if isRedditHost(host) {
		if blocked, reason := IsBlockedRedditPath(r.URL.Path, r.URL.RawQuery); blocked {
			s.emit(host, r.URL.Path, true, reason)
			writeBlockPage(w, host, r.URL.Path, reason)
			return
		}
		s.emit(host, r.URL.Path, false, "sfw reddit path")
	} else if isYandexHost(host) {
		s.emit(host, r.URL.Path, false, "yandex family mode enforced")
	}

	s.proxy.ServeHTTP(w, r)
}

func (s *Server) emit(domain, path string, blocked bool, reason string) {
	if s.onEvent != nil {
		s.onEvent(domain, path, blocked, reason)
	}
}

func is4chanHost(host string) bool {
	h := strings.ToLower(host)
	return h == "4chan.org" || strings.HasSuffix(h, ".4chan.org") ||
		h == "4channel.org" || strings.HasSuffix(h, ".4channel.org") ||
		h == "4cdn.org" || strings.HasSuffix(h, ".4cdn.org")
}

func isRedditHost(host string) bool {
	h := strings.ToLower(host)
	return h == "reddit.com" || strings.HasSuffix(h, ".reddit.com")
}

func isYandexHost(host string) bool {
	h := strings.ToLower(host)
	for _, sfx := range []string{"yandex.com", "yandex.ru", "ya.ru", "yandex.com.tr", "yandex.uz", "yandex.kz", "yandex.by"} {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}

func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func formatBlockPage(host, path, reason string) string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Blocked by Project AEGIS</title>
<style>body{font-family:system-ui,sans-serif;background:#111;color:#eee;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
.box{max-width:520px;padding:32px;border:1px solid #333;border-radius:12px;background:#1a1a1a}
h1{color:#ff5c5c;margin-top:0}code{background:#262626;padding:2px 6px;border-radius:4px}</style></head>
<body><div class="box"><h1>Blocked by Project AEGIS</h1>
<p>NSFW subforum access is blocked while keeping SFW boards and subreddits open.</p>
<p><b>Target:</b> <code>%s%s</code><br><b>Reason:</b> <code>%s</code></p>
</div></body></html>`, host, path, reason)
}

func writeBlockPage(w http.ResponseWriter, host, path, reason string) {
	body := formatBlockPage(host, path, reason)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(body))
}

// resolvePublicIPv4 resolves host over raw UDP DNS directly to 1.1.1.1 / 8.8.8.8,
// completely bypassing Windows hosts (which points Reddit/4chan at 127.0.22.44).
func (s *Server) resolvePublicIPv4(ctx context.Context, host string) (net.IP, error) {
	key := strings.ToLower(strings.TrimSpace(host))
	now := time.Now()
	s.mu.Lock()
	if ent, ok := s.dnsCache[key]; ok && now.Before(ent.expires) {
		s.mu.Unlock()
		return ent.ip, nil
	}
	s.mu.Unlock()

	query, err := buildDNSAQuery(key)
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, ns := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		d := net.Dialer{Timeout: 3 * time.Second}
		rawConn, err := d.DialContext(ctx, "udp", ns)
		if err != nil {
			lastErr = err
			continue
		}
		c := s.wrapTrackedConn(proto.ProtoUDP, rawConn)
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(query); err != nil {
			lastErr = err
			_ = c.Close()
			continue
		}
		buf := make([]byte, 1500)
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		ip, err := parseDNSAResponse(buf[:n])
		if err != nil {
			lastErr = err
			continue
		}
		s.mu.Lock()
		s.dnsCache[key] = dnsCacheEntry{ip: ip, expires: time.Now().Add(60 * time.Second)}
		s.mu.Unlock()
		return ip, nil
	}
	if lastErr == nil {
		lastErr = errors.New("public dns lookup failed")
	}
	return nil, lastErr
}

func buildDNSAQuery(host string) ([]byte, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("empty hostname")
	}
	var id [2]byte
	_, _ = rand.Read(id[:])

	var q []byte
	q = append(q, id[0], id[1])
	q = binary.BigEndian.AppendUint16(q, 0x0100) // RD=1
	q = binary.BigEndian.AppendUint16(q, 1)      // QDCOUNT=1
	q = append(q, 0, 0, 0, 0, 0, 0)              // AN/NS/AR
	for _, lbl := range strings.Split(host, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid dns label in %q", host)
		}
		q = append(q, byte(len(lbl)))
		q = append(q, lbl...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, proto.DNSTypeA)
	q = binary.BigEndian.AppendUint16(q, 1) // IN
	return q, nil
}

func parseDNSAResponse(resp []byte) (net.IP, error) {
	if len(resp) < 12 {
		return nil, errors.New("short dns response")
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return nil, errors.New("no dns answers")
	}

	pos := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(resp, pos)
		if err != nil || next+4 > len(resp) {
			return nil, errors.New("malformed dns question")
		}
		pos = next + 4
	}

	for i := 0; i < anCount && pos < len(resp); i++ {
		next, err := skipDNSName(resp, pos)
		if err != nil || next+10 > len(resp) {
			break
		}
		pos = next
		rrType := binary.BigEndian.Uint16(resp[pos : pos+2])
		rdLen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdLen > len(resp) {
			break
		}
		if rrType == proto.DNSTypeA && rdLen == 4 {
			ip := net.IPv4(resp[pos], resp[pos+1], resp[pos+2], resp[pos+3]).To4()
			if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				return ip, nil
			}
		}
		pos += rdLen
	}
	return nil, errors.New("no valid public ipv4 answer")
}

func skipDNSName(b []byte, pos int) (int, error) {
	for pos < len(b) {
		l := int(b[pos])
		if l == 0 {
			return pos + 1, nil
		}
		if (l & 0xC0) == 0xC0 {
			if pos+2 > len(b) {
				return 0, errors.New("truncated dns pointer")
			}
			return pos + 2, nil
		}
		pos += 1 + l
	}
	return 0, errors.New("truncated dns name")
}
