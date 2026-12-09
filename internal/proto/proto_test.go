package proto

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func buildSyntheticClientHello(sni string, padSize int, includeECH bool) []byte {
	var exts []byte
	if includeECH {
		exts = append(exts, 0xfe, 0x0d, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04)
	}
	if padSize > 0 {
		exts = append(exts, 0x00, 0x15)
		exts = binary.BigEndian.AppendUint16(exts, uint16(padSize))
		exts = append(exts, make([]byte, padSize)...)
	}
	if sni != "" {
		nameBytes := []byte(sni)
		entryLen := 1 + 2 + len(nameBytes)
		extLen := 2 + entryLen
		exts = append(exts, 0x00, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(extLen))
		exts = binary.BigEndian.AppendUint16(exts, uint16(entryLen))
		exts = append(exts, 0x00)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(nameBytes)))
		exts = append(exts, nameBytes...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)              // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher suites
	body = append(body, 0x01, 0x00)              // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01) // ClientHello
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestParseTLSClientHello_PQAndFragmented(t *testing.T) {
	// ~1900 byte PQ-like ClientHello with SNI at the tail
	hello := buildSyntheticClientHello("www.youtube.com", 1800, false)
	if len(hello) < 1800 {
		t.Fatalf("expected large hello, got %d", len(hello))
	}

	// Partial slice -> NeedMore
	_, st := ParseTLSClientHello(hello[:900])
	if st != StatusNeedMore {
		t.Fatalf("expected StatusNeedMore, got %v", st)
	}

	// Full -> SNI extracted
	res, st := ParseTLSClientHello(hello)
	if st != StatusOK || res.SNI != "www.youtube.com" || res.HasECH {
		t.Fatalf("unexpected parse result: st=%v res=%+v", st, res)
	}

	// With ECH extension
	helloECH := buildSyntheticClientHello("cloudflare-ech.com", 100, true)
	resECH, st := ParseTLSClientHello(helloECH)
	if st != StatusOK || resECH.SNI != "cloudflare-ech.com" || !resECH.HasECH {
		t.Fatalf("unexpected ECH result: st=%v res=%+v", st, resECH)
	}

	// Encrypted mid-stream / non-ClientHello handshake record (e.g. TLS 1.3 pre-existing connection) -> NotApplicable
	if _, st := ParseTLSClientHello([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x99, 0x00, 0x00, 0x01, 0x00}); st != StatusNotApplicable {
		t.Fatalf("expected StatusNotApplicable for encrypted/non-ClientHello handshake record, got %v", st)
	}

	// Corrupted ClientHello (handshake type 0x01 with invalid length/body) -> Malformed
	if _, st := ParseTLSClientHello([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}); st != StatusMalformed {
		t.Fatalf("expected StatusMalformed for corrupted ClientHello, got %v", st)
	}
}

func TestParseHTTPAndSOCKS5(t *testing.T) {
	httpReq := []byte("CONNECT x.com:443 HTTP/1.1\r\nHost: x.com:443\r\n\r\n")
	if _, st := ParseHTTPRequest(httpReq[:15]); st != StatusNeedMore {
		t.Fatalf("expected NeedMore for partial HTTP, got %v", st)
	}
	parsed, st := ParseHTTPRequest(httpReq)
	if st != StatusOK || parsed.Host != "x.com:443" || parsed.Method != "CONNECT" {
		t.Fatalf("unexpected HTTP parse: st=%v req=%+v", st, parsed)
	}

	// Single-byte method prefixes must not trigger LooksLikeHTTP
	if LooksLikeHTTP([]byte("P")) || LooksLikeHTTP([]byte("G")) || LooksLikeHTTP([]byte("POST")) {
		t.Fatalf("LooksLikeHTTP should require trailing space after method")
	}
	if !LooksLikeHTTP([]byte("CONNECT ")) || !LooksLikeHTTP([]byte("GET ")) {
		t.Fatalf("LooksLikeHTTP should match complete method + space")
	}

	// Non-HTTP streams starting with HTTP method words must yield StatusNotApplicable immediately
	for _, nonHTTP := range [][]byte{
		[]byte("GET not_http\nmore"),
		[]byte("POST \x00\x01\x02"),
		append([]byte("POST "), make([]byte, 4100)...),
	} {
		if _, st := ParseHTTPRequest(nonHTTP); st != StatusNotApplicable {
			t.Fatalf("expected StatusNotApplicable for %q, got %v", nonHTTP[:min(len(nonHTTP), 24)], st)
		}
	}

	// SOCKS5 greeting + domain CONNECT
	var s5 []byte
	s5 = append(s5, 0x05, 0x01, 0x00) // greeting
	s5 = append(s5, 0x05, 0x01, 0x00, 0x03, byte(len("reddit.com")))
	s5 = append(s5, []byte("reddit.com")...)
	s5 = append(s5, 0x01, 0xBB) // port 443

	s5Req, st := ParseSOCKS5Stream(s5)
	if st != StatusOK || s5Req.Host != "reddit.com" || s5Req.Port != 443 || s5Req.IsIP {
		t.Fatalf("unexpected SOCKS5 parse: st=%v req=%+v", st, s5Req)
	}

	// SOCKS5 IPv4 FakeIP (ATYP=0x01) followed by TLS
	var s5IP []byte
	s5IP = append(s5IP, 0x05, 0x01, 0x00)
	s5IP = append(s5IP, 0x05, 0x01, 0x00, 0x01, 198, 18, 0, 5, 0x01, 0xBB)
	s5IPReq, st := ParseSOCKS5Stream(s5IP)
	if st != StatusOK || !s5IPReq.IsIP || s5IPReq.Host != "198.18.0.5" {
		t.Fatalf("unexpected SOCKS5 IPv4 parse: st=%v req=%+v", st, s5IPReq)
	}
}

func buildDNSQueryBytes(name string, qtype uint16, isTCP bool) []byte {
	var q []byte
	q = binary.BigEndian.AppendUint16(q, 0xABCD)
	q = binary.BigEndian.AppendUint16(q, 0x0100) // RD=1
	q = binary.BigEndian.AppendUint16(q, 1)      // QD=1
	q = append(q, make([]byte, 6)...)            // AN/NS/AR
	for _, lbl := range bytes.Split([]byte(name), []byte(".")) {
		q = append(q, byte(len(lbl)))
		q = append(q, lbl...)
	}
	q = append(q, 0x00)
	q = binary.BigEndian.AppendUint16(q, qtype)
	q = binary.BigEndian.AppendUint16(q, 1) // IN
	if isTCP {
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		return append(framed, q...)
	}
	return q
}

func TestDNSParseAndForge(t *testing.T) {
	raw := buildDNSQueryBytes("www.reddit.com", DNSTypeA, false)
	q, err := ParseDNSQuery(raw, false)
	if err != nil || q.QName != "www.reddit.com" || q.QType != DNSTypeA {
		t.Fatalf("ParseDNSQuery failed: err=%v q=%+v", err, q)
	}
	nx, err := ForgeDNSReply(q, false, DNSRCodeNXDomain, nil, nil)
	if err != nil || (nx[3]&0x0F) != DNSRCodeNXDomain || binary.BigEndian.Uint16(nx[0:2]) != 0xABCD {
		t.Fatalf("ForgeDNSReply NXDOMAIN invalid: err=%v nx=%x", err, nx)
	}

	safe, err := ForgeDNSReply(q, false, DNSRCodeNoError, net.ParseIP("216.239.38.120"), nil)
	if err != nil || binary.BigEndian.Uint16(safe[6:8]) != 1 {
		t.Fatalf("ForgeDNSReply SafeSearch invalid: err=%v safe=%x", err, safe)
	}
}

func TestBuildTCPRSTAndUDPReply(t *testing.T) {
	orig := PacketInfo{
		Version:  4,
		Proto:    ProtoTCP,
		SrcIP:    netip.MustParseAddr("10.0.0.2"),
		DstIP:    netip.MustParseAddr("1.2.3.4"),
		SrcPort:  55000,
		DstPort:  443,
		TCPSeq:   1000,
		TCPAck:   2000,
		TCPFlags: 0x18,
		Payload:  []byte{0x16, 0x03, 0x01},
	}
	rst, err := BuildTCPRSTReply(orig)
	if err != nil {
		t.Fatalf("BuildTCPRSTReply error: %v", err)
	}
	parsed, err := ParseIPPacket(rst)
	if err != nil || parsed.SrcPort != 443 || parsed.DstPort != 55000 || (parsed.TCPFlags&0x04) == 0 {
		t.Fatalf("invalid forged RST packet: err=%v parsed=%+v", err, parsed)
	}
}

func FuzzTLSAndDNS(f *testing.F) {
	f.Add(buildSyntheticClientHello("example.com", 32, false))
	f.Add(buildDNSQueryBytes("youtube.com", DNSTypeHTTPS, false))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseTLSClientHello(data)
		_, _ = ParseHTTPRequest(data)
		_, _ = ParseSOCKS5Stream(data)
		_, _ = ParseDNSQuery(data, false)
	})
}
