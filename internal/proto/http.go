package proto

import (
	"bytes"
	"net/url"
	"strings"
)

var httpMethods = []string{
	"CONNECT ",
	"GET ",
	"POST ",
	"HEAD ",
	"PUT ",
	"DELETE ",
	"OPTIONS ",
	"PATCH ",
	"TRACE ",
}

type HTTPRequest struct {
	Method      string
	Target      string
	Host        string
	HeaderBytes int
}

// LooksLikeHTTP returns true if buf begins with or is a valid prefix of an HTTP method.
func LooksLikeHTTP(buf []byte) bool {
	if len(buf) == 0 {
		return false
	}
	s := string(buf)
	for _, m := range httpMethods {
		if len(s) < len(m) {
			if strings.HasPrefix(m, s) {
				return true
			}
		} else if strings.HasPrefix(s, m) {
			return true
		}
	}
	return false
}

// ParseHTTPRequest parses an HTTP request line and headers (CONNECT or plain HTTP).
func ParseHTTPRequest(buf []byte) (HTTPRequest, ParseStatus) {
	var req HTTPRequest
	if len(buf) > 16384 {
		return req, StatusMalformed
	}

	// Locate end of headers (\r\n\r\n or \n\n)
	hdrEnd := -1
	sepLen := 4
	if idx := bytes.Index(buf, []byte("\r\n\r\n")); idx >= 0 {
		hdrEnd = idx
		sepLen = 4
	} else if idx := bytes.Index(buf, []byte("\n\n")); idx >= 0 {
		hdrEnd = idx
		sepLen = 2
	}

	if hdrEnd < 0 {
		if !LooksLikeHTTP(buf) && !bytes.Contains(buf, []byte("HTTP/")) {
			// Check first line before deciding malformed vs need more.
			if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
				return req, StatusMalformed
			}
			if len(buf) > 16 {
				return req, StatusMalformed
			}
		}
		return req, StatusNeedMore
	}

	rawHdr := string(buf[:hdrEnd])
	req.HeaderBytes = hdrEnd + sepLen

	lines := strings.Split(strings.ReplaceAll(rawHdr, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return req, StatusMalformed
	}

	reqParts := strings.SplitN(lines[0], " ", 3)
	if len(reqParts) != 3 || !strings.HasPrefix(reqParts[2], "HTTP/") {
		return req, StatusMalformed
	}
	req.Method = strings.ToUpper(reqParts[0])
	req.Target = reqParts[1]

	// Parse Host header
	var hostHeader string
	for _, line := range lines[1:] {
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			k := strings.TrimSpace(line[:colon])
			if strings.EqualFold(k, "Host") {
				hostHeader = strings.TrimSpace(line[colon+1:])
				break
			}
		}
	}

	if req.Method == "CONNECT" {
		req.Host = req.Target
		if req.Host == "" {
			req.Host = hostHeader
		}
	} else {
		if strings.HasPrefix(strings.ToLower(req.Target), "http://") || strings.HasPrefix(strings.ToLower(req.Target), "https://") {
			if u, err := url.Parse(req.Target); err == nil && u.Host != "" {
				req.Host = u.Host
			}
		}
		if req.Host == "" {
			req.Host = hostHeader
		}
	}

	if req.Host == "" {
		return req, StatusMalformed
	}
	return req, StatusOK
}
