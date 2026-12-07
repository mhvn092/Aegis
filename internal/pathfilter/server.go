package pathfilter

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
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

type Server struct {
	ca          *CA
	isMixed     func(string) bool
	onEvent     EventFunc
	mu          sync.Mutex
	trackSocket SocketTrackerFunc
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
		ca:      ca,
		isMixed: isMixed,
		onEvent: onEvent,
	}

	// Custom upstream transport: uses system loopback proxy if active, OR resolves directly via
	// public DNS (1.1.1.1:53 / 8.8.8.8:53) so we NEVER loop back into hosts 127.0.22.44.
	directResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			c, err := d.DialContext(ctx, "udp", "1.1.1.1:53")
			if err != nil {
				c, err = d.DialContext(ctx, "udp", "8.8.8.8:53")
			}
			if err != nil {
				return nil, err
			}
			return s.wrapTrackedConn(proto.ProtoUDP, c), nil
		},
	}
	directDialer := &net.Dialer{
		Timeout:  10 * time.Second,
		Resolver: directResolver,
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := directDialer.DialContext(ctx, network, address)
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
			if isRedditHost(host) {
				SanitizeRedditRequest(pr.Out)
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
