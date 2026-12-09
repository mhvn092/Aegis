package flow

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"aegis/internal/classify"
	"aegis/internal/lists"
	"aegis/internal/proto"
)

func buildIPv4TCPPacket(srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, payload []byte) []byte {
	s4 := netip.MustParseAddr(srcIP).As4()
	d4 := netip.MustParseAddr(dstIP).As4()
	totalLen := 40 + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = proto.ProtoTCP
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])

	l4 := pkt[20:]
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint32(l4[4:8], seq)
	binary.BigEndian.PutUint32(l4[8:12], ack)
	l4[12] = 0x50
	l4[13] = 0x18
	copy(l4[20:], payload)
	return pkt
}

func buildTestTLSClientHello(sni string, pad int) []byte {
	var exts []byte
	if pad > 0 {
		exts = append(exts, 0x00, 0x15)
		exts = binary.BigEndian.AppendUint16(exts, uint16(pad))
		exts = append(exts, make([]byte, pad)...)
	}
	nb := []byte(sni)
	exts = append(exts, 0x00, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(5+len(nb)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(3+len(nb)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(nb)))
	exts = append(exts, nb...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestOneByteFragmentationAndOutOfOrder(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// Blocked domain split into 1-byte segments sent out-of-order
	hello := buildTestTLSClientHello("x.com", 50)
	var heldCount int
	var gotBlock bool

	// Send byte 0 first, then out-of-order 1-byte segments (2 before 1, 4 before 3, etc.)
	order := []int{0, 2, 1, 4, 3}
	for i := 5; i < len(hello); i++ {
		order = append(order, i)
	}

	for _, idx := range order {
		pkt := buildIPv4TCPPacket("10.0.0.2", "151.101.1.140", 51000, 443, uint32(1000+idx), 1, hello[idx:idx+1])
		dec := eng.InspectPacket(pkt, false, now)
		if dec.Action == ActionHold {
			heldCount++
		} else if dec.Action == ActionBlockRST {
			gotBlock = true
			if dec.Verdict != lists.VerdictBlockPlatform {
				t.Fatalf("expected BLOCK_PLATFORM, got %v", dec.Verdict)
			}
			break
		}
	}
	if !gotBlock || heldCount == 0 {
		t.Fatalf("expected fragmented x.com to hold then block: gotBlock=%v heldCount=%d", gotBlock, heldCount)
	}
}

func TestYouTubeTwoSegmentPQAndObserveMode(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	hello := buildTestTLSClientHello("www.youtube.com", 1800)
	mid := len(hello) / 2

	p1 := buildIPv4TCPPacket("10.0.0.2", "142.250.1.1", 52000, 443, 100, 1, hello[:mid])
	d1 := eng.InspectPacket(p1, false, now)
	if d1.Action != ActionHold {
		t.Fatalf("expected ActionHold for 1st PQ segment, got %v", d1.Action)
	}

	p2 := buildIPv4TCPPacket("10.0.0.2", "142.250.1.1", 52000, 443, uint32(100+mid), 1, hello[mid:])
	d2 := eng.InspectPacket(p2, false, now)
	if d2.Action != ActionPass || d2.Verdict != lists.VerdictAllowProtected || len(d2.HeldPackets) != 2 {
		t.Fatalf("expected YouTube PQ pass with 2 released packets, got %+v", d2)
	}
}

func TestSOCKS5FakeIPChainedToInnerTLS(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// Non-pipelined 3-flight SOCKS5: greeting -> FakeIP CONNECT -> inner TLS x.com
	g := []byte{0x05, 0x01, 0x00}
	p0 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54000, 10809, 1, 1, g)
	d0 := eng.InspectPacket(p0, true, now)
	if d0.Action != ActionPass || len(d0.HeldPackets) != 1 {
		t.Fatalf("expected SOCKS5 greeting to release immediately, got %+v", d0)
	}

	req := []byte{0x05, 0x01, 0x00, 0x01, 198, 18, 0, 5, 0x01, 0xBB}
	p1 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54000, 10809, uint32(1+len(g)), 1, req)
	d1 := eng.InspectPacket(p1, true, now)
	if d1.Action != ActionPass || len(d1.HeldPackets) != 1 {
		t.Fatalf("expected SOCKS5 FakeIP CONNECT to release immediately, got %+v", d1)
	}

	tlsHello := buildTestTLSClientHello("x.com", 20)
	p2 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54000, 10809, uint32(1+len(g)+len(req)), 1, tlsHello)
	d2 := eng.InspectPacket(p2, true, now)
	if d2.Action != ActionBlockRST || d2.Domain != "x.com" {
		t.Fatalf("expected ActionBlockRST for x.com inside SOCKS5 FakeIP tunnel, got %+v", d2)
	}
}

func TestHTTPConnectInteractiveAndDomainFronting(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// Flight 1: CONNECT www.youtube.com:443 -> must release immediately
	conn := []byte("CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\n\r\n")
	p1 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54100, 10809, 100, 1, conn)
	d1 := eng.InspectPacket(p1, true, now)
	if d1.Action != ActionPass || len(d1.HeldPackets) != 1 {
		t.Fatalf("expected HTTP CONNECT to release immediately without deadlock, got %+v", d1)
	}

	// Flight 2: inner TLS YouTube -> allowed
	yt := buildTestTLSClientHello("www.youtube.com", 20)
	p2 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54100, 10809, uint32(100+len(conn)), 1, yt)
	d2 := eng.InspectPacket(p2, true, now)
	if d2.Action != ActionPass || d2.Verdict != lists.VerdictAllowProtected {
		t.Fatalf("expected inner YouTube TLS to pass, got %+v", d2)
	}

	// Domain-fronting via clean CONNECT google.com + inner pornhub.com -> blocked
	connG := []byte("CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n")
	q1 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54101, 10809, 100, 1, connG)
	if dq1 := eng.InspectPacket(q1, true, now); dq1.Action != ActionPass {
		t.Fatalf("expected CONNECT google.com release, got %+v", dq1)
	}
	evil := buildTestTLSClientHello("pornhub.com", 20)
	q2 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 54101, 10809, uint32(100+len(connG)), 1, evil)
	if dq2 := eng.InspectPacket(q2, true, now); dq2.Action != ActionBlockRST {
		t.Fatalf("expected domain-fronted pornhub.com to block, got %+v", dq2)
	}
}

func TestLowTTLGarbageDecoyDoesNotPoisonYouTube(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// Low-TTL garbage decoy packet (TTL=3) sent by zapret/GoodbyeDPI before real YouTube TLS
	garbage := buildIPv4TCPPacket("10.0.0.2", "142.250.1.1", 55001, 443, 1000, 1, []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0xFF, 0xFF})
	garbage[8] = 3 // TTL=3
	dg := eng.InspectPacket(garbage, false, now)
	if dg.Action != ActionPass {
		t.Fatalf("low-TTL non-blocked decoy should pass without poisoning stream, got %+v", dg)
	}

	yt := buildTestTLSClientHello("www.youtube.com", 20)
	pReal := buildIPv4TCPPacket("10.0.0.2", "142.250.1.1", 55001, 443, 1000, 1, yt)
	dr := eng.InspectPacket(pReal, false, now)
	if dr.Action != ActionPass || dr.Verdict != lists.VerdictAllowProtected {
		t.Fatalf("real YouTube ClientHello after low-TTL decoy must pass, got %+v", dr)
	}
}

func TestGoogleDNSPassesUnmodifiedForFakeIP(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	// Build minimal UDP DNS query for www.google.com A
	var dns []byte
	dns = binary.BigEndian.AppendUint16(dns, 0x1122)
	dns = binary.BigEndian.AppendUint16(dns, 0x0100)
	dns = binary.BigEndian.AppendUint16(dns, 1)
	dns = append(dns, make([]byte, 6)...)
	dns = append(dns, 3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0)
	dns = binary.BigEndian.AppendUint16(dns, proto.DNSTypeA)
	dns = binary.BigEndian.AppendUint16(dns, 1)

	s4 := netip.MustParseAddr("10.0.0.2").As4()
	d4 := netip.MustParseAddr("198.18.0.2").As4()
	pkt := make([]byte, 28+len(dns))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = proto.ProtoUDP
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], 53000)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(dns)))
	copy(pkt[28:], dns)

	dec := eng.InspectPacket(pkt, false, time.Now())
	if dec.Action != ActionPass || len(dec.ReplyPacket) != 0 {
		t.Fatalf("www.google.com DNS query must pass unmodified to FakeIP DNS, got %+v", dec)
	}
}

func buildTestTLSClientHelloWithECH(sni string, includeECH bool) []byte {
	var exts []byte
	if includeECH {
		exts = append(exts, 0xfe, 0x0d, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04)
	}
	nb := []byte(sni)
	exts = append(exts, 0x00, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(5+len(nb)))
	exts = binary.BigEndian.AppendUint16(exts, uint16(3+len(nb)))
	exts = append(exts, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(nb)))
	exts = append(exts, nb...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestGreaseECHAllowedWhileRealECHOuterBlocked(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// Chrome/Xray GREASE ECH on normal domain (ps.freezen.shop) and googleusercontent must PASS
	for i, host := range []string{"ps.freezen.shop", "lh3.googleusercontent.com"} {
		hello := buildTestTLSClientHelloWithECH(host, true)
		pkt := buildIPv4TCPPacket("10.0.0.2", "1.2.3.4", uint16(56000+i), 443, 1, 1, hello)
		dec := eng.InspectPacket(pkt, false, now)
		if dec.Action != ActionPass {
			t.Fatalf("GREASE ECH on clean host %s should pass, got %+v", host, dec)
		}
	}

	// Real ECH outer name (cloudflare-ech.com) MUST still block
	helloECH := buildTestTLSClientHelloWithECH("cloudflare-ech.com", true)
	pktECH := buildIPv4TCPPacket("10.0.0.2", "1.2.3.4", 56010, 443, 1, 1, helloECH)
	decECH := eng.InspectPacket(pktECH, false, now)
	if decECH.Action != ActionBlockRST || decECH.Verdict != lists.VerdictBlockECH {
		t.Fatalf("cloudflare-ech.com must block with BLOCK_ECH, got %+v", decECH)
	}
}

func TestTLSServerHelloAndLoopbackSOCKS5RepliesPass(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// TLS ServerHello (handshake type 0x02) must pass as non-ClientHello
	shBody := append([]byte{0x03, 0x03}, make([]byte, 40)...)
	shHS := append([]byte{0x02, 0x00, 0x00, byte(len(shBody))}, shBody...)
	shRec := append([]byte{0x16, 0x03, 0x03, 0x00, byte(len(shHS))}, shHS...)
	pSH := buildIPv4TCPPacket("10.0.0.2", "10.0.0.1", 443, 56100, 1, 1, shRec)
	if dec := eng.InspectPacket(pSH, false, now); dec.Action != ActionPass {
		t.Fatalf("TLS ServerHello must pass without BLOCK_MALFORMED, got %+v", dec)
	}

	// Loopback SOCKS5 server reply (0x05 0x00) standalone and on reverse flow must pass
	pReply := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 10808, 56200, 1, 1, []byte{0x05, 0x00})
	if dec := eng.InspectPacket(pReply, true, now); dec.Action != ActionPass {
		t.Fatalf("SOCKS5 server reply 0x05 0x00 must pass, got %+v", dec)
	}

	// Forward loopback SOCKS5 flow followed by reverse server reply
	pFwd := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 56201, 10808, 1, 1, []byte{0x05, 0x01, 0x00})
	_ = eng.InspectPacket(pFwd, true, now)
	pRev := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 10808, 56201, 1, 4, []byte{0x05, 0x00})
	if dec := eng.InspectPacket(pRev, true, now); dec.Action != ActionPass {
		t.Fatalf("reverse loopback flow must pass immediately, got %+v", dec)
	}
}

func TestMixedPlatformPathFilterEnforcement(t *testing.T) {
	pt := NewProcessTable()
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), pt, nil)
	eng.SetSelfPID(9999)
	now := time.Now()

	// 1. Traffic destined to local path filter 127.0.22.44 passes immediately
	hello := buildTestTLSClientHello("www.reddit.com", 20)
	pLocal := buildIPv4TCPPacket("127.0.0.1", "127.0.22.44", 57000, 443, 1, 1, hello)
	if dec := eng.InspectPacket(pLocal, true, now); dec.Action != ActionPass {
		t.Fatalf("traffic to 127.0.22.44 path filter must pass, got %+v", dec)
	}

	// 2. Direct/proxy bypass attempt from browser PID != 9999 -> BLOCK_MIXED_BYPASS
	pBypass := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 57001, 10809, 1, 1, hello)
	dec := eng.InspectPacket(pBypass, true, now)
	if dec.Action != ActionBlockRST || dec.Verdict != lists.VerdictBlockMixedBypass {
		t.Fatalf("expected BLOCK_MIXED_BYPASS on proxy bypass, got %+v", dec)
	}

	// 3. AegisCore selfPID (9999) upstream connection passes untouched
	tSelf := Tuple{Proto: proto.ProtoTCP, SrcIP: netip.MustParseAddr("10.0.0.2"), DstIP: netip.MustParseAddr("151.101.1.140"), SrcPort: 57002, DstPort: 443}
	pt.Set(tSelf, 9999)
	pSelf := buildIPv4TCPPacket("10.0.0.2", "151.101.1.140", 57002, 443, 1, 1, hello)
	if decSelf := eng.InspectPacket(pSelf, false, now); decSelf.Action != ActionPass {
		t.Fatalf("selfPID upstream connection must pass, got %+v", decSelf)
	}

	// 4. DNS A query for www.reddit.com -> forged reply 127.0.22.44
	var dns []byte
	dns = binary.BigEndian.AppendUint16(dns, 0x2233)
	dns = binary.BigEndian.AppendUint16(dns, 0x0100)
	dns = binary.BigEndian.AppendUint16(dns, 1)
	dns = append(dns, make([]byte, 6)...)
	dns = append(dns, 3, 'w', 'w', 'w', 6, 'r', 'e', 'd', 'd', 'i', 't', 3, 'c', 'o', 'm', 0)
	dns = binary.BigEndian.AppendUint16(dns, proto.DNSTypeA)
	dns = binary.BigEndian.AppendUint16(dns, 1)

	s4 := netip.MustParseAddr("10.0.0.2").As4()
	d4 := netip.MustParseAddr("198.18.0.2").As4()
	udpPkt := make([]byte, 28+len(dns))
	udpPkt[0] = 0x45
	binary.BigEndian.PutUint16(udpPkt[2:4], uint16(len(udpPkt)))
	udpPkt[8] = 64
	udpPkt[9] = proto.ProtoUDP
	copy(udpPkt[12:16], s4[:])
	copy(udpPkt[16:20], d4[:])
	binary.BigEndian.PutUint16(udpPkt[20:22], 57100)
	binary.BigEndian.PutUint16(udpPkt[22:24], 53)
	binary.BigEndian.PutUint16(udpPkt[24:26], uint16(8+len(dns)))
	copy(udpPkt[28:], dns)

	decDNS := eng.InspectPacket(udpPkt, false, now)
	if decDNS.Action != ActionInjectReply || len(decDNS.ReplyPacket) < 4 {
		t.Fatalf("expected ActionInjectReply 127.0.22.44 for mixed platform DNS, got %+v", decDNS)
	}
	n := len(decDNS.ReplyPacket)
	if decDNS.ReplyPacket[n-4] != 127 || decDNS.ReplyPacket[n-3] != 0 || decDNS.ReplyPacket[n-2] != 22 || decDNS.ReplyPacket[n-1] != 44 {
		t.Fatalf("expected forged DNS IP 127.0.22.44, got %v", decDNS.ReplyPacket[n-4:n])
	}
}

func TestDecoyConflictingPacketBlockedIfAdult(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// Real segment starts with YouTube, overlapping decoy tries pornhub.com
	yt := buildTestTLSClientHello("www.youtube.com", 20)
	evil := buildTestTLSClientHello("pornhub.com", 20)

	p1 := buildIPv4TCPPacket("10.0.0.2", "1.1.1.1", 55000, 443, 1000, 1, yt[:10])
	eng.InspectPacket(p1, false, now)

	// Overlapping conflicting segment containing full evil ClientHello
	pDecoy := buildIPv4TCPPacket("10.0.0.2", "1.1.1.1", 55000, 443, 1000, 1, evil)
	d := eng.InspectPacket(pDecoy, false, now)
	if d.Action != ActionBlockRST {
		t.Fatalf("expected conflicting evil decoy to block flow, got %v", d.Action)
	}
}

func TestSelfSocketBypassPreventsHFlowRace(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), NewProcessTable(), nil)
	eng.SetSelfPID(9999)
	now := time.Now()

	// 1. TCP CONNECT to loopback proxy for www.reddit.com with pid=0 (before H_FLOW arrives)
	connectPayload := []byte("CONNECT www.reddit.com:443 HTTP/1.1\r\nHost: www.reddit.com:443\r\n\r\n")
	unregPkt := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 58100, 10809, 100, 1, connectPayload)
	if dec := eng.InspectPacket(unregPkt, true, now); dec.Action != ActionBlockRST || dec.Verdict != lists.VerdictBlockMixedBypass {
		t.Fatalf("expected unregistered pid=0 mixed proxy bypass to block, got %+v", dec)
	}

	// Register TCP source socket -> even with pid=0 and a fresh flow port, must pass immediately
	tcpAddr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 58101}
	eng.RegisterSelfSocket(proto.ProtoTCP, tcpAddr)
	regPkt := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 58101, 10809, 100, 1, connectPayload)
	if dec := eng.InspectPacket(regPkt, true, now); dec.Action != ActionPass || dec.Path != "PF" {
		t.Fatalf("expected registered self TCP socket to pass, got %+v", dec)
	}
	eng.UnregisterSelfSocket(proto.ProtoTCP, tcpAddr)

	// New port after unregister (or same unregistered tuple) blocks again
	pAfterUnreg := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 58101, 10809, 200, 1, connectPayload)
	if dec := eng.InspectPacket(pAfterUnreg, true, now); dec.Action != ActionBlockRST || dec.Verdict != lists.VerdictBlockMixedBypass {
		t.Fatalf("expected packet after UnregisterSelfSocket to block again, got %+v", dec)
	}

	// 2. UDP DNS A query for www.reddit.com to 1.1.1.1:53 with pid=0
	var dns []byte
	dns = binary.BigEndian.AppendUint16(dns, 0x3344)
	dns = binary.BigEndian.AppendUint16(dns, 0x0100)
	dns = binary.BigEndian.AppendUint16(dns, 1)
	dns = append(dns, make([]byte, 6)...)
	dns = append(dns, 3, 'w', 'w', 'w', 6, 'r', 'e', 'd', 'd', 'i', 't', 3, 'c', 'o', 'm', 0)
	dns = binary.BigEndian.AppendUint16(dns, proto.DNSTypeA)
	dns = binary.BigEndian.AppendUint16(dns, 1)

	buildUDPPkt := func(srcPort uint16) []byte {
		s4 := netip.MustParseAddr("10.0.0.2").As4()
		d4 := netip.MustParseAddr("1.1.1.1").As4()
		pkt := make([]byte, 28+len(dns))
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64
		pkt[9] = proto.ProtoUDP
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], 53)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(dns)))
		copy(pkt[28:], dns)
		return pkt
	}

	if dec := eng.InspectPacket(buildUDPPkt(58200), false, now); dec.Action != ActionInjectReply {
		t.Fatalf("expected unregistered mixed DNS query to inject 127.0.22.44, got %+v", dec)
	}

	udpAddr := &net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 58201}
	eng.RegisterSelfSocket(proto.ProtoUDP, udpAddr)
	if dec := eng.InspectPacket(buildUDPPkt(58201), false, now); dec.Action != ActionPass || dec.Path != "PF" {
		t.Fatalf("expected registered self UDP DNS socket to pass directly to 1.1.1.1, got %+v", dec)
	}
	eng.UnregisterSelfSocket(proto.ProtoUDP, udpAddr)
}

func TestRefreshFromWindowsSocketTables(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(500 * time.Millisecond)
		}
	}()

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("tcp dial failed: %v", err)
	}
	defer conn.Close()

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen failed: %v", err)
	}
	defer udpConn.Close()

	pt := NewProcessTable()
	pt.RefreshFromOS()

	la := conn.LocalAddr().(*net.TCPAddr)
	ra := conn.RemoteAddr().(*net.TCPAddr)
	tcpTuple := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.AddrFrom4([4]byte(la.IP.To4())),
		DstIP:   netip.AddrFrom4([4]byte(ra.IP.To4())),
		SrcPort: uint16(la.Port),
		DstPort: uint16(ra.Port),
	}
	wantPID := uint32(os.Getpid())
	if got := pt.LookupOrRefresh(tcpTuple); got != wantPID {
		t.Fatalf("TCP LookupOrRefresh = %d, want current PID %d", got, wantPID)
	}

	ua := udpConn.LocalAddr().(*net.UDPAddr)
	udpTuple := Tuple{
		Proto:   proto.ProtoUDP,
		SrcIP:   netip.AddrFrom4([4]byte(ua.IP.To4())),
		DstIP:   netip.MustParseAddr("1.1.1.1"),
		SrcPort: uint16(ua.Port),
		DstPort: 53,
	}
	if got := pt.LookupOrRefresh(udpTuple); got != wantPID {
		t.Fatalf("UDP LookupOrRefresh = %d, want current PID %d", got, wantPID)
	}
}

func TestTrustedTunnelAppOuterBypassWhileLoopbackStillInspected(t *testing.T) {
	pt := NewProcessTable()
	const xrayPID = uint32(4242)
	const browserPID = uint32(5151)

	eng := NewEngine(classify.NewClassifier(nil, nil, nil), pt, func(pid uint32) bool {
		return pid == xrayPID
	})
	now := time.Now()

	// 1. Non-loopback outer TCP from trusted xray.exe (e.g. VLESS/REALITY obfuscated TLS record)
	outerTuple := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.MustParseAddr("192.168.100.2"),
		DstIP:   netip.MustParseAddr("45.10.20.30"),
		SrcPort: 59001,
		DstPort: 443,
	}
	pt.Set(outerTuple, xrayPID)
	obfuscatedTLS := []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}
	outerPkt := buildIPv4TCPPacket("192.168.100.2", "45.10.20.30", 59001, 443, 1, 1, obfuscatedTLS)
	if dec := eng.InspectPacket(outerPkt, false, now); dec.Action != ActionPass || dec.Path != "TUN" {
		t.Fatalf("trusted xray.exe outer tunnel must pass untouched, got %+v", dec)
	}

	// 2. Non-loopback UDP QUIC from trusted xray.exe must also pass
	quicTuple := Tuple{
		Proto:   proto.ProtoUDP,
		SrcIP:   netip.MustParseAddr("192.168.100.2"),
		DstIP:   netip.MustParseAddr("45.10.20.30"),
		SrcPort: 59002,
		DstPort: 443,
	}
	pt.Set(quicTuple, xrayPID)
	s4 := netip.MustParseAddr("192.168.100.2").As4()
	d4 := netip.MustParseAddr("45.10.20.30").As4()
	quicPayload := []byte{0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00}
	quicPkt := make([]byte, 28+len(quicPayload))
	quicPkt[0] = 0x45
	binary.BigEndian.PutUint16(quicPkt[2:4], uint16(len(quicPkt)))
	quicPkt[8] = 64
	quicPkt[9] = proto.ProtoUDP
	copy(quicPkt[12:16], s4[:])
	copy(quicPkt[16:20], d4[:])
	binary.BigEndian.PutUint16(quicPkt[20:22], 59002)
	binary.BigEndian.PutUint16(quicPkt[22:24], 443)
	binary.BigEndian.PutUint16(quicPkt[24:26], uint16(8+len(quicPayload)))
	copy(quicPkt[28:], quicPayload)
	if dec := eng.InspectPacket(quicPkt, false, now); dec.Action != ActionPass || dec.Path != "TUN" {
		t.Fatalf("trusted xray.exe QUIC must pass, got %+v", dec)
	}

	// 3. Browser traffic on loopback HTTP proxy -> pornhub.com STILL blocked
	loopTuple := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 59003,
		DstPort: 10809,
	}
	pt.Set(loopTuple, browserPID)
	badConnect := []byte("CONNECT pornhub.com:443 HTTP/1.1\r\nHost: pornhub.com:443\r\n\r\n")
	badPkt := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59003, 10809, 1, 1, badConnect)
	if dec := eng.InspectPacket(badPkt, true, now); dec.Action != ActionBlockRST || dec.Verdict != lists.VerdictBlockCore {
		t.Fatalf("expected loopback pornhub.com to still block with BLOCK_CORE, got %+v", dec)
	}
}

func TestTrustedTunnelLoopbackForwardingAndBrowserInspection(t *testing.T) {
	pt := NewProcessTable()
	const happdPID = uint32(5424)
	const browserPID = uint32(6161)

	eng := NewEngine(classify.NewClassifier(nil, nil, nil), pt, func(pid uint32) bool {
		return pid == happdPID
	})
	now := time.Now()

	// 1. Trusted happd.exe forwarding boards.4chan.org ClientHello on loopback 127.0.0.1:10808 -> ActionPass (Path: "TUN")
	happdTuple := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 10572,
		DstPort: 10808,
	}
	pt.Set(happdTuple, happdPID)
	chanHello := buildTestTLSClientHello("boards.4chan.org", 0)
	happdPkt := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 10572, 10808, 1, 1, chanHello)
	if dec := eng.InspectPacket(happdPkt, true, now); dec.Action != ActionPass || dec.Path != "TUN" {
		t.Fatalf("expected trusted happd.exe loopback forwarding to pass with Path=TUN, got %+v", dec)
	}

	// 2. Untrusted browser sending CONNECT pornhub.com:443 on loopback 127.0.0.1:10809 -> BLOCK_CORE
	b1Tuple := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 59101,
		DstPort: 10809,
	}
	pt.Set(b1Tuple, browserPID)
	b1Pkt := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59101, 10809, 1, 1, []byte("CONNECT pornhub.com:443 HTTP/1.1\r\nHost: pornhub.com:443\r\n\r\n"))
	if dec := eng.InspectPacket(b1Pkt, true, now); dec.Action != ActionBlockRST || dec.Verdict != lists.VerdictBlockCore {
		t.Fatalf("expected untrusted browser pornhub CONNECT to block with BLOCK_CORE, got %+v", dec)
	}

	// 3. Untrusted browser sending CONNECT boards.4chan.org:443 on loopback 127.0.0.1:10809 -> BLOCK_MIXED_BYPASS
	b2Tuple := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 59102,
		DstPort: 10809,
	}
	pt.Set(b2Tuple, browserPID)
	b2Pkt := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59102, 10809, 1, 1, []byte("CONNECT boards.4chan.org:443 HTTP/1.1\r\nHost: boards.4chan.org:443\r\n\r\n"))
	if dec := eng.InspectPacket(b2Pkt, true, now); dec.Action != ActionBlockRST || dec.Verdict != lists.VerdictBlockMixedBypass {
		t.Fatalf("expected untrusted browser boards.4chan.org CONNECT to block with BLOCK_MIXED_BYPASS, got %+v", dec)
	}
}

func TestLoopbackPortReuseAndNonHTTPPrefixPasses(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()

	// 1. DeleteFlowIfOlder removes closed flow before ephemeral port reuse while sparing brand-new flows
	t1 := Tuple{
		Proto:   proto.ProtoTCP,
		SrcIP:   netip.MustParseAddr("127.0.0.1"),
		DstIP:   netip.MustParseAddr("127.0.0.1"),
		SrcPort: 59200,
		DstPort: 10809,
	}
	pBad := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59200, 10809, 100, 1, []byte("CONNECT pornhub.com:443 HTTP/1.1\r\nHost: pornhub.com:443\r\n\r\n"))
	if dec := eng.InspectPacket(pBad, true, now); dec.Action != ActionBlockRST {
		t.Fatalf("expected initial pornhub CONNECT to block, got %+v", dec)
	}
	// Too recent (createdAt == now > now-25ms) -> spared if racing EventFlowDeleted
	eng.DeleteFlowIfOlder(t1, now.Add(-25*time.Millisecond))
	pBlockedReuse := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59200, 10809, 200, 1, []byte("CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n"))
	if dec := eng.InspectPacket(pBlockedReuse, true, now); dec.Action != ActionBlockRST {
		t.Fatalf("expected flow newer than cutoff not to be deleted, got %+v", dec)
	}
	// Closed >25ms later -> cleared cleanly so reused port works for Google
	eng.DeleteFlowIfOlder(t1, now.Add(50*time.Millisecond))
	if dec := eng.InspectPacket(pBlockedReuse, true, now.Add(60*time.Millisecond)); dec.Action != ActionPass {
		t.Fatalf("expected reused port after DeleteFlowIfOlder to pass Google CONNECT, got %+v", dec)
	}

	// 2. ISN jump on StatePostProxy port reuse resets cleanly instead of overflowing stream buffer
	pConn := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59201, 10809, 500, 1, []byte("CONNECT www.google.com:443 HTTP/1.1\r\nHost: www.google.com:443\r\n\r\n"))
	if dec := eng.InspectPacket(pConn, true, now); dec.Action != ActionPass {
		t.Fatalf("expected CONNECT pass, got %+v", dec)
	}
	pReusedISN := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59201, 10809, 900000000, 1, []byte("CONNECT www.youtube.com:443 HTTP/1.1\r\nHost: www.youtube.com:443\r\n\r\n"))
	if dec := eng.InspectPacket(pReusedISN, true, now.Add(time.Second)); dec.Action != ActionPass {
		t.Fatalf("expected StatePostProxy ISN jump reset to pass new CONNECT, got %+v", dec)
	}

	// 3. Non-HTTP IPC streams starting with "P" or "GET " pass cleanly instead of handshake timeout
	p1 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59202, 4911, 1, 1, []byte("P"))
	if dec := eng.InspectPacket(p1, true, now); dec.Action != ActionHold {
		t.Fatalf("expected 1-byte 'P' to hold briefly in StateNew, got %+v", dec)
	}
	p2 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59202, 4911, 2, 1, []byte("\x00\x01\x02"))
	if dec := eng.InspectPacket(p2, true, now); dec.Action != ActionPass || len(dec.HeldPackets) != 2 {
		t.Fatalf("expected non-HTTP IPC after 'P' to release 2 packets, got %+v", dec)
	}

	pGetText := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59203, 4911, 1, 1, []byte("GET custom_ipc_cmd\npayload"))
	if dec := eng.InspectPacket(pGetText, true, now); dec.Action != ActionPass || dec.Reason != "non-http stream" {
		t.Fatalf("expected non-HTTP 'GET ' line to pass as non-http stream, got %+v", dec)
	}
}

func TestPostProxyModerateISNJumpAndOverlappingRetransmit(t *testing.T) {
	c := classify.NewClassifier([]string{"pornhub.com"}, nil, nil)
	eng := NewEngine(c, nil, nil)
	now := time.Now()

	// 1. Moderate ISN jump (> MaxStreamBufBytes=16384, < 65536) on StatePostProxy port reuse resets cleanly
	req := []byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	p1 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59301, 10809, 1000, 1, req)
	if dec := eng.InspectPacket(p1, true, now); dec.Action != ActionPass {
		t.Fatalf("expected initial CONNECT pass, got %+v", dec)
	}
	pJump := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59301, 10809, 1000+uint32(len(req))+20000, 1, req)
	if dec := eng.InspectPacket(pJump, true, now.Add(time.Second)); dec.Action != ActionPass {
		t.Fatalf("expected 20KB ISN jump reset on StatePostProxy to pass new CONNECT, got %+v", dec)
	}

	// 2. Overlapping retransmission spanning consumed prefix + post-baseSeq ClientHello still inspects SNI
	p2 := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59302, 10809, 500, 1, req)
	if dec := eng.InspectPacket(p2, true, now); dec.Action != ActionPass {
		t.Fatalf("expected CONNECT pass, got %+v", dec)
	}
	ch := buildTestTLSClientHello("www.pornhub.com", 0)
	combined := append(append([]byte(nil), req[len(req)-10:]...), ch...)
	pOverlap := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59302, 10809, 500+uint32(len(req))-10, 1, combined)
	if dec := eng.InspectPacket(pOverlap, true, now); dec.Action != ActionBlockRST || dec.Domain != "www.pornhub.com" {
		t.Fatalf("expected overlapping retransmit+ClientHello for pornhub to block, got %+v", dec)
	}

	// 3. Handshake timeout reason includes diagnostic state/port/prefix metadata
	pPartial := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59303, 10809, 100, 1, ch[:20])
	if dec := eng.InspectPacket(pPartial, true, now); dec.Action != ActionHold {
		t.Fatalf("expected partial ClientHello hold, got %+v", dec)
	}
	pRetry := buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59303, 10809, 100, 1, ch[:20])
	decTO := eng.InspectPacket(pRetry, true, now.Add(HandshakeTimeout+time.Second))
	if decTO.Action != ActionBlockRST || !strings.Contains(decTO.Reason, "handshake timeout (st=") || !strings.Contains(decTO.Reason, "p=59303->10809") {
		t.Fatalf("expected diagnostic handshake timeout reason, got %+v", decTO)
	}
}

func TestPostProxyGapResyncsInsteadOfStalling(t *testing.T) {
	eng := NewEngine(classify.NewClassifier(nil, nil, nil), nil, nil)
	now := time.Now()
	req := []byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	if dec := eng.InspectPacket(buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59401, 10809, 100, 1, req), true, now); dec.Action != ActionPass {
		t.Fatalf("expected CONNECT pass, got %+v", dec)
	}
	// Data arrives 1506 bytes past the consumed CONNECT prefix (earlier bytes never buffered).
	gap := uint32(100 + len(req) + 1506)
	dec := eng.InspectPacket(buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59401, 10809, gap, 1, []byte{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}), true, now)
	if dec.Action != ActionPass {
		t.Fatalf("expected gap segment to pass, got %+v", dec)
	}
	dec = eng.InspectPacket(buildIPv4TCPPacket("127.0.0.1", "127.0.0.1", 59401, 10809, gap+10, 1, []byte{9, 9, 9}), true, now.Add(5*time.Second))
	if dec.Action != ActionPass {
		t.Fatalf("expected no handshake timeout after resync, got %+v", dec)
	}
}
