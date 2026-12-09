package flow

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"aegis/internal/classify"
	"aegis/internal/lists"
	"aegis/internal/proto"
)

var (
	mixedFilterIP      = netip.MustParseAddr("127.0.22.44")
	mixedFilterIP4Byte = net.IPv4(127, 0, 22, 44)
)

const (
	MaxStreamBufBytes = 16384
	HandshakeTimeout  = 3 * time.Second
	FlowIdleTTL       = 2 * time.Minute
)

type Tuple struct {
	Proto   uint8
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
}

type FlowState uint8

const (
	StateNew FlowState = iota
	StatePostProxy
	StateTLS
	StateHTTP
	StateSOCKS5Greeting
	StateSOCKS5Request
	StateAllowed
	StateBlocked
)

type Action uint8

const (
	ActionPass Action = iota
	ActionHold // Buffered awaiting handshake completion (drop packet temporarily or re-inject held segments once allowed)
	ActionBlockRST
	ActionBlockDrop
	ActionInjectReply
)

type Decision struct {
	Action      Action
	ReplyPacket []byte
	HeldPackets [][]byte // Released when a buffered flow is decided as ALLOW
	Domain      string
	Verdict     lists.Verdict
	Reason      string
	ProcessID   uint32
	Path        string // A=Direct, B=TUN/Unknown, C=Loopback, D=RemoteProxy
}

type tcpFlow struct {
	state       FlowState
	createdAt   time.Time
	flightStart time.Time
	lastSeen    time.Time
	baseSeqSet  bool
	baseSeq     uint32
	stream      []byte
	present     []bool
	held        [][]byte
	decoys      [][]byte
	firstPkt    proto.PacketInfo
	hasFirst    bool
	pid         uint32
}

type ProcessTable struct {
	mu          sync.RWMutex
	byKey       map[Tuple]uint32
	udpByPort   map[uint16]uint32
	lastRefresh time.Time
}

func NewProcessTable() *ProcessTable {
	return &ProcessTable{
		byKey:     make(map[Tuple]uint32),
		udpByPort: make(map[uint16]uint32),
	}
}

func (pt *ProcessTable) Set(t Tuple, pid uint32) {
	pt.mu.Lock()
	pt.byKey[t] = pid
	pt.mu.Unlock()
}

func (pt *ProcessTable) Delete(t Tuple) {
	pt.mu.Lock()
	delete(pt.byKey, t)
	pt.mu.Unlock()
}

func (pt *ProcessTable) Lookup(t Tuple) uint32 {
	pt.mu.RLock()
	pid := pt.byKey[t]
	pt.mu.RUnlock()
	return pid
}

type LogEntry struct {
	Seq       uint64    `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Domain    string    `json:"domain"`
	Verdict   string    `json:"verdict"`
	Reason    string    `json:"reason"`
	Path      string    `json:"path"`
	ProcessID uint32    `json:"pid"`
	Blocked   bool      `json:"blocked"`
	Observed  bool      `json:"observed"`
}

type selfSocketKey struct {
	Proto uint8
	IP    netip.Addr
	Port  uint16
}

// Engine inspects outbound packets across direct, TUN, and loopback paths.
type Engine struct {
	classifier   *classify.Classifier
	procTable    *ProcessTable
	trustedCheck func(pid uint32) bool
	observeOnly  bool
	selfPID      uint32

	selfMu      sync.RWMutex
	selfSockets map[selfSocketKey]struct{}

	mu          sync.Mutex
	flows       map[Tuple]*tcpFlow
	logs        []LogEntry
	logHead     int
	blockedLogs []LogEntry
	blockedHead int
	nextSeq     uint64
	blocked     uint64
	allowed     uint64
}

func NewEngine(c *classify.Classifier, pt *ProcessTable, trustedCheck func(pid uint32) bool) *Engine {
	return &Engine{
		classifier:   c,
		procTable:    pt,
		trustedCheck: trustedCheck,
		selfSockets:  make(map[selfSocketKey]struct{}),
		flows:        make(map[Tuple]*tcpFlow),
		logs:         make([]LogEntry, 0, 512),
		blockedLogs:  make([]LogEntry, 0, 256),
	}
}

func (e *Engine) SetSelfPID(pid uint32) {
	e.mu.Lock()
	e.selfPID = pid
	e.mu.Unlock()
}

func socketKeyFromAddr(protoNum uint8, addr net.Addr) (selfSocketKey, bool) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a == nil || a.Port <= 0 {
			return selfSocketKey{}, false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return selfSocketKey{}, false
		}
		return selfSocketKey{Proto: protoNum, IP: ip.Unmap(), Port: uint16(a.Port)}, true
	case *net.UDPAddr:
		if a == nil || a.Port <= 0 {
			return selfSocketKey{}, false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return selfSocketKey{}, false
		}
		return selfSocketKey{Proto: protoNum, IP: ip.Unmap(), Port: uint16(a.Port)}, true
	default:
		return selfSocketKey{}, false
	}
}

// RegisterSelfSocket records an active local socket opened by AegisCore's pathfilter
// before any packets are written, avoiding any race with H_FLOW PID assignment.
func (e *Engine) RegisterSelfSocket(protoNum uint8, addr net.Addr) {
	k, ok := socketKeyFromAddr(protoNum, addr)
	if !ok {
		return
	}
	e.selfMu.Lock()
	e.selfSockets[k] = struct{}{}
	e.selfMu.Unlock()
}

// UnregisterSelfSocket removes a previously registered AegisCore upstream socket on close.
func (e *Engine) UnregisterSelfSocket(protoNum uint8, addr net.Addr) {
	k, ok := socketKeyFromAddr(protoNum, addr)
	if !ok {
		return
	}
	e.selfMu.Lock()
	delete(e.selfSockets, k)
	e.selfMu.Unlock()
}

func (e *Engine) isSelfSocket(protoNum uint8, srcIP netip.Addr, srcPort uint16) bool {
	if srcPort == 0 || !srcIP.IsValid() {
		return false
	}
	ip := srcIP.Unmap()
	e.selfMu.RLock()
	_, ok := e.selfSockets[selfSocketKey{Proto: protoNum, IP: ip, Port: srcPort}]
	if !ok {
		// Also match wildcard bind addresses if reported as 0.0.0.0 / ::
		if ip.Is4() {
			_, ok = e.selfSockets[selfSocketKey{Proto: protoNum, IP: netip.IPv4Unspecified(), Port: srcPort}]
		} else {
			_, ok = e.selfSockets[selfSocketKey{Proto: protoNum, IP: netip.IPv6Unspecified(), Port: srcPort}]
		}
	}
	e.selfMu.RUnlock()
	return ok
}

func (e *Engine) RecordExternalEvent(domain, path, reason string, blocked, observed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	target := domain
	if path != "" && path != "/" {
		target = domain + path
	}
	v := "ALLOW_PATH"
	if blocked {
		v = "BLOCK_PATH"
	}
	e.recordLog(LogEntry{
		Timestamp: time.Now(),
		Domain:    target,
		Verdict:   v,
		Reason:    reason,
		Path:      "PF",
		ProcessID: e.selfPID,
		Blocked:   blocked,
		Observed:  observed,
	})
}

func (e *Engine) SetObserveOnly(v bool) {
	e.mu.Lock()
	e.observeOnly = v
	e.mu.Unlock()
}

func (e *Engine) ObserveOnly() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.observeOnly
}

func (e *Engine) Stats() (allowed, blocked uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.allowed, e.blocked
}

func (e *Engine) RecentLogs(onlyBlocked bool, limit int) []LogEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	if onlyBlocked {
		n := len(e.blockedLogs)
		var out []LogEntry
		for i := 0; i < n; i++ {
			var idx int
			if n < 256 {
				idx = n - 1 - i
			} else {
				idx = (e.blockedHead - 1 - i + 256) % 256
			}
			out = append(out, e.blockedLogs[idx])
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return out
	}
	n := len(e.logs)
	var out []LogEntry
	// Walk newest -> oldest even when the 512-entry ring buffer has wrapped.
	for i := 0; i < n; i++ {
		var idx int
		if n < 512 {
			idx = n - 1 - i
		} else {
			idx = (e.logHead - 1 - i + 512) % 512
		}
		out = append(out, e.logs[idx])
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (e *Engine) recordLog(entry LogEntry) {
	e.nextSeq++
	entry.Seq = e.nextSeq
	if entry.Blocked {
		e.blocked++
		if len(e.blockedLogs) < 256 {
			e.blockedLogs = append(e.blockedLogs, entry)
		} else {
			e.blockedLogs[e.blockedHead] = entry
			e.blockedHead = (e.blockedHead + 1) % 256
		}
	} else {
		e.allowed++
	}
	if len(e.logs) < 512 {
		e.logs = append(e.logs, entry)
	} else {
		e.logs[e.logHead] = entry
		e.logHead = (e.logHead + 1) % 512
	}
}

// InspectPacket processes one outbound IP packet and returns the forwarding/drop/reply decision.
func (e *Engine) InspectPacket(raw []byte, isLoopback bool, now time.Time) Decision {
	pkt, err := proto.ParseIPPacket(raw)
	if err != nil {
		return Decision{Action: ActionPass}
	}

	tuple := Tuple{
		Proto:   pkt.Proto,
		SrcIP:   pkt.SrcIP,
		DstIP:   pkt.DstIP,
		SrcPort: pkt.SrcPort,
		DstPort: pkt.DstPort,
	}

	var pid uint32
	if e.procTable != nil {
		pid = e.procTable.LookupOrRefresh(tuple)
	}

	e.mu.Lock()
	selfPID := e.selfPID
	e.mu.Unlock()
	if e.isSelfSocket(pkt.Proto, pkt.SrcIP, pkt.SrcPort) || (selfPID != 0 && pid == selfPID) || pkt.DstIP == mixedFilterIP {
		return Decision{Action: ActionPass, ProcessID: pid, Path: "PF"}
	}
	if pid != 0 && e.trustedCheck != nil && e.trustedCheck(pid) {
		return Decision{Action: ActionPass, ProcessID: pid, Path: "TUN"}
	}

	pathLabel := "A"
	if isLoopback {
		pathLabel = "C"
	}

	if pkt.Proto == proto.ProtoUDP {
		return e.inspectUDP(pkt, pid, isLoopback, pathLabel, now)
	}
	if pkt.Proto == proto.ProtoTCP {
		return e.inspectTCP(pkt, tuple, pid, isLoopback, pathLabel, now)
	}
	return Decision{Action: ActionPass, ProcessID: pid, Path: pathLabel}
}

func (e *Engine) inspectUDP(pkt proto.PacketInfo, pid uint32, isLoopback bool, pathLabel string, now time.Time) Decision {
	// 1. DNS port 53 (in-place, FakeIP-safe per §3.5)
	if pkt.DstPort == 53 && len(pkt.Payload) > 0 {
		q, err := proto.ParseDNSQuery(pkt.Payload, false)
		if err != nil {
			return Decision{Action: ActionPass, ProcessID: pid, Path: pathLabel}
		}
		res := e.classifier.Classify(q.QName)

		e.mu.Lock()
		obs := e.observeOnly
		e.recordLog(LogEntry{
			Timestamp: now,
			Domain:    res.Normalized,
			Verdict:   res.Verdict.String(),
			Reason:    res.Reason,
			Path:      pathLabel,
			ProcessID: pid,
			Blocked:   res.Verdict.IsBlocked(),
			Observed:  obs,
		})
		e.mu.Unlock()

		if obs {
			return Decision{Action: ActionPass, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
		}

		if res.Verdict.IsBlocked() {
			dnsResp, err := proto.ForgeDNSReply(q, false, proto.DNSRCodeNXDomain, nil, nil)
			if err == nil {
				if udpPkt, err := proto.BuildUDPReply(pkt, dnsResp); err == nil {
					return Decision{Action: ActionInjectReply, ReplyPacket: udpPkt, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
				}
			}
			return Decision{Action: ActionBlockDrop, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
		}

		// Redirect mixed-platform DNS (Reddit & 4chan) to local path filter 127.0.22.44
		if e.classifier.IsMixedPlatform(q.QName) {
			if q.QType == proto.DNSTypeA {
				if dnsResp, err := proto.ForgeDNSReply(q, false, proto.DNSRCodeNoError, mixedFilterIP4Byte, nil); err == nil {
					if udpPkt, err := proto.BuildUDPReply(pkt, dnsResp); err == nil {
						return Decision{Action: ActionInjectReply, ReplyPacket: udpPkt, Domain: res.Normalized, Verdict: res.Verdict, Reason: "route mixed platform to path filter", ProcessID: pid, Path: pathLabel}
					}
				}
			} else if q.QType == proto.DNSTypeAAAA {
				if dnsResp, err := proto.ForgeDNSReply(q, false, proto.DNSRCodeNoError, nil, nil); err == nil {
					if udpPkt, err := proto.BuildUDPReply(pkt, dnsResp); err == nil {
						return Decision{Action: ActionInjectReply, ReplyPacket: udpPkt, Domain: res.Normalized, Verdict: res.Verdict, Reason: "suppress mixed platform IPv6", ProcessID: pid, Path: pathLabel}
					}
				}
			}
		}

		// TYPE 65 (HTTPS) / TYPE 64 (SVCB) stripping for non-protected domains (§3.5)
		if (q.QType == proto.DNSTypeHTTPS || q.QType == proto.DNSTypeSVCB) && res.Verdict != lists.VerdictAllowProtected {
			dnsResp, err := proto.ForgeDNSReply(q, false, proto.DNSRCodeNoError, nil, nil)
			if err == nil {
				if udpPkt, err := proto.BuildUDPReply(pkt, dnsResp); err == nil {
					return Decision{Action: ActionInjectReply, ReplyPacket: udpPkt, Domain: res.Normalized, Verdict: res.Verdict, Reason: "strip type 65/64 ECH record", ProcessID: pid, Path: pathLabel}
				}
			}
		}

		return Decision{Action: ActionPass, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
	}

	// 2. QUIC / HTTP/3 blocking for untrusted processes (§3.4)
	if !isLoopback && (pkt.DstPort == 443 || proto.IsQUICLongHeader(pkt.Payload)) {
		if e.trustedCheck != nil && pid != 0 && e.trustedCheck(pid) {
			return Decision{Action: ActionPass, ProcessID: pid, Path: pathLabel}
		}
		e.mu.Lock()
		obs := e.observeOnly
		e.mu.Unlock()
		if !obs {
			return Decision{Action: ActionBlockDrop, Verdict: lists.VerdictBlockMalformed, Reason: "quic disabled for non-tunnel process", ProcessID: pid, Path: pathLabel}
		}
	}

	return Decision{Action: ActionPass, ProcessID: pid, Path: pathLabel}
}

func (e *Engine) inspectTCP(pkt proto.PacketInfo, tuple Tuple, pid uint32, isLoopback bool, pathLabel string, now time.Time) Decision {
	// TCP DNS port 53
	if pkt.DstPort == 53 && len(pkt.Payload) > 2 {
		q, err := proto.ParseDNSQuery(pkt.Payload, true)
		if err == nil {
			res := e.classifier.Classify(q.QName)
			e.mu.Lock()
			obs := e.observeOnly
			e.recordLog(LogEntry{
				Timestamp: now,
				Domain:    res.Normalized,
				Verdict:   res.Verdict.String(),
				Reason:    res.Reason,
				Path:      pathLabel,
				ProcessID: pid,
				Blocked:   res.Verdict.IsBlocked(),
				Observed:  obs,
			})
			e.mu.Unlock()
			if !obs && res.Verdict.IsBlocked() {
				if reply, err := proto.ForgeDNSReply(q, true, proto.DNSRCodeNXDomain, nil, nil); err == nil {
					if tcpReply, err := proto.BuildTCPPayloadReply(pkt, reply); err == nil {
						return Decision{Action: ActionInjectReply, ReplyPacket: tcpReply, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
					}
				}
				return Decision{Action: ActionBlockRST, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
			}
			return Decision{Action: ActionPass, Domain: res.Normalized, Verdict: res.Verdict, Reason: res.Reason, ProcessID: pid, Path: pathLabel}
		}
	}

	if len(pkt.Payload) == 0 {
		return Decision{Action: ActionPass, ProcessID: pid, Path: pathLabel}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	obs := e.observeOnly
	f, exists := e.flows[tuple]
	if !exists {
		if isLoopback {
			rev := Tuple{Proto: tuple.Proto, SrcIP: tuple.DstIP, DstIP: tuple.SrcIP, SrcPort: tuple.DstPort, DstPort: tuple.SrcPort}
			if _, revExists := e.flows[rev]; revExists {
				f = &tcpFlow{
					state:       StateAllowed,
					createdAt:   now,
					flightStart: now,
					lastSeen:    now,
					pid:         pid,
				}
				e.flows[tuple] = f
				return Decision{Action: ActionPass, ProcessID: pid, Path: pathLabel}
			}
		}
		f = &tcpFlow{
			state:       StateNew,
			createdAt:   now,
			flightStart: now,
			lastSeen:    now,
			pid:         pid,
		}
		e.flows[tuple] = f
	}
	f.lastSeen = now
	if f.pid == 0 && pid != 0 {
		f.pid = pid
	}

	if f.state == StateAllowed {
		return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
	}
	if f.state == StateBlocked {
		if obs {
			return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
		}
		return Decision{Action: ActionBlockRST, ProcessID: f.pid, Path: pathLabel}
	}

	if !f.hasFirst {
		f.firstPkt = pkt
		f.hasFirst = true
	}

	// Low-TTL decoy packets (e.g. GoodbyeDPI / zapret fake ClientHellos with TTL 1-8):
	// scan for blocked domains and pass immediately without poisoning the authoritative stream (§3.3).
	if !isLoopback && pkt.TTL > 0 && pkt.TTL <= 8 {
		if d := e.inspectCandidateBytes(pkt.Payload, isLoopback); d != nil && d.Verdict.IsBlocked() {
			return e.blockFlowLocked(f, pkt, obs, d.Normalized, d.Verdict, "low-TTL decoy blocked: "+d.Reason, pathLabel, now)
		}
		return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
	}

	// Check timeout on active buffered flight (§3.3: fail-closed)
	if len(f.stream) > 0 && now.Sub(f.flightStart) > HandshakeTimeout && f.state != StateNew {
		contig := contiguousPrefixLen(f.present)
		relCur := int(int32(pkt.TCPSeq - f.baseSeq))
		reason := fmt.Sprintf("handshake timeout (st=%d p=%d->%d len=%d c=%d rel=%d pfx=%s)",
			f.state, pkt.SrcPort, pkt.DstPort, len(f.stream), contig, relCur, streamPreviewHex(f.stream, f.present, 8))
		return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockMalformed, reason, pathLabel, now)
	}
	if len(f.stream) == 0 {
		f.flightStart = now
	}

	// Reassemble payload by sequence number; track conflicting/decoy payloads separately.
	if !f.baseSeqSet {
		f.baseSeq = pkt.TCPSeq
		f.baseSeqSet = true
	}

	payload := pkt.Payload
	rel := int(int32(pkt.TCPSeq - f.baseSeq))
	if (f.state == StatePostProxy || f.state == StateSOCKS5Request) && len(f.stream) == 0 && (rel < -MaxStreamBufBytes || rel > MaxStreamBufBytes) {
		// Stale post-proxy entry collided with a new connection's ISN on port reuse.
		f.state = StateNew
		f.flightStart = now
		f.baseSeq = pkt.TCPSeq
		f.held = nil
		f.present = nil
		f.decoys = nil
		rel = 0
	}
	if (f.state == StatePostProxy || f.state == StateSOCKS5Request) && len(f.stream) == 0 && rel > 0 {
		// Bytes between baseSeq and this segment were already forwarded without being buffered
		// (e.g. proxy-stage bytes). Waiting for them would stall until handshake timeout; resync.
		f.baseSeq = pkt.TCPSeq
		rel = 0
	}
	if rel < 0 {
		// Segment precedes current baseSeq (e.g. retransmission of already-consumed SOCKS5/CONNECT prefix, or pre-base segment).
		shift := -rel
		if f.state == StateNew && shift+len(f.stream) <= MaxStreamBufBytes {
			// Prepend earlier segment and update baseSeq
			newStream := make([]byte, shift+len(f.stream))
			newPresent := make([]bool, shift+len(f.present))
			copy(newStream[shift:], f.stream)
			copy(newPresent[shift:], f.present)
			f.stream = newStream
			f.present = newPresent
			f.baseSeq = pkt.TCPSeq
			rel = 0
		} else if shift < len(payload) {
			// Retransmitted prefix overlapping unconsumed post-baseSeq bytes: trim already-consumed prefix.
			payload = payload[shift:]
			rel = 0
		} else {
			return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
		}
	}
	if rel+len(payload) > MaxStreamBufBytes {
		if f.state == StateNew {
			f.state = StateAllowed
			return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
		}
		reason := fmt.Sprintf("stream buffer overflow (st=%d p=%d->%d len=%d rel=%d plen=%d)",
			f.state, pkt.SrcPort, pkt.DstPort, len(f.stream), rel, len(payload))
		return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockMalformed, reason, pathLabel, now)
	}

	end := rel + len(payload)
	if end > len(f.stream) {
		grow := end - len(f.stream)
		f.stream = append(f.stream, make([]byte, grow)...)
		f.present = append(f.present, make([]bool, grow)...)
	}

	// Detect overlapping/conflicting decoy bytes (e.g. GoodbyeDPI/zapret)
	conflict := false
	for i := 0; i < len(payload); i++ {
		if f.present[rel+i] && f.stream[rel+i] != payload[i] {
			conflict = true
			break
		}
	}
	if conflict {
		f.decoys = append(f.decoys, append([]byte(nil), payload...))
		// Classify decoy buffer immediately if it contains a standalone handshake
		if d := e.inspectCandidateBytes(payload, isLoopback); d != nil && d.Verdict.IsBlocked() {
			return e.blockFlowLocked(f, pkt, obs, d.Normalized, d.Verdict, "decoy handshake blocked: "+d.Reason, pathLabel, now)
		}
	} else {
		for i := 0; i < len(payload); i++ {
			f.stream[rel+i] = payload[i]
			f.present[rel+i] = true
		}
	}

	// Hold raw packet copy while handshake is unresolved (unless in observe mode)
	if !obs {
		cp := make([]byte, len(pkt.Raw))
		copy(cp, pkt.Raw)
		f.held = append(f.held, cp)
	}

	// Contiguous prefix length from offset 0
	contigLen := contiguousPrefixLen(f.present)
	if contigLen == 0 {
		if obs {
			return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
		}
		return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
	}

	return e.advanceFlowStateLocked(f, pkt, contigLen, isLoopback, obs, pathLabel, now)
}

func (e *Engine) advanceFlowStateLocked(f *tcpFlow, pkt proto.PacketInfo, contigLen int, isLoopback, obs bool, pathLabel string, now time.Time) Decision {
	data := f.stream[:contigLen]

	for {
		if len(data) == 0 {
			if obs {
				return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
			}
			return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
		}

		if f.state == StateNew || f.state == StatePostProxy {
			switch {
			case proto.LooksLikeTLSHandshake(data):
				f.state = StateTLS
			case proto.LooksLikeHTTP(data):
				f.state = StateHTTP
			case isLoopback && f.state == StateNew && proto.LooksLikeSOCKS5(data):
				f.state = StateSOCKS5Greeting
			default:
				// Wait for up to 8 bytes before classifying as OPAQUE if prefix could still be HTTP
				if len(data) < 8 && couldBeHTTPPrefix(data) {
					if obs {
						return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
					}
					return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
				}
				f.state = StateAllowed
				return e.allowFlowLocked(f, obs, "", lists.VerdictAllow, "opaque stream", pathLabel, now)
			}
		}

		switch f.state {
		case StateTLS:
			tlsRes, st := proto.ParseTLSClientHello(data)
			if st == proto.StatusNeedMore {
				if obs {
					return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
				}
				return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
			}
			if st == proto.StatusNotApplicable {
				f.state = StateAllowed
				return e.allowFlowLocked(f, obs, "", lists.VerdictAllow, "non-clienthello tls", pathLabel, now)
			}
			if st == proto.StatusMalformed {
				return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockMalformed, "malformed tls clienthello", pathLabel, now)
			}
			if tlsRes.SNI == "" {
				if tlsRes.HasECH {
					return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockECH, "ech without allowed sni", pathLabel, now)
				}
				f.state = StateAllowed
				return e.allowFlowLocked(f, obs, "", lists.VerdictAllow, "tls no sni", pathLabel, now)
			}
			cRes := e.classifier.Classify(tlsRes.SNI)
			if cRes.Verdict.IsBlocked() {
				return e.blockFlowLocked(f, pkt, obs, cRes.Normalized, cRes.Verdict, cRes.Reason, pathLabel, now)
			}
			if !obs && e.classifier.IsMixedPlatform(cRes.Normalized) && pkt.DstIP != mixedFilterIP {
				return e.blockFlowLocked(f, pkt, obs, cRes.Normalized, lists.VerdictBlockMixedBypass, "direct/proxy bypass of mixed-platform path filter", pathLabel, now)
			}
			f.state = StateAllowed
			return e.allowFlowLocked(f, obs, cRes.Normalized, cRes.Verdict, cRes.Reason, pathLabel, now)

		case StateHTTP:
			httpReq, st := proto.ParseHTTPRequest(data)
			if st == proto.StatusNeedMore {
				if obs {
					return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
				}
				return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
			}
			if st == proto.StatusNotApplicable {
				f.state = StateAllowed
				return e.allowFlowLocked(f, obs, "", lists.VerdictAllow, "non-http stream", pathLabel, now)
			}
			if st == proto.StatusMalformed {
				return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockMalformed, "malformed http request", pathLabel, now)
			}
			if httpReq.Method == "CONNECT" && !isLoopback && pathLabel == "A" {
				pathLabel = "D"
			}
			cRes := e.classifier.Classify(httpReq.Host)
			if cRes.Verdict.IsBlocked() {
				return e.blockFlowLocked(f, pkt, obs, cRes.Normalized, cRes.Verdict, cRes.Reason, pathLabel, now)
			}
			if !obs && e.classifier.IsMixedPlatform(cRes.Normalized) && pkt.DstIP != mixedFilterIP {
				return e.blockFlowLocked(f, pkt, obs, cRes.Normalized, lists.VerdictBlockMixedBypass, "http proxy bypass of mixed-platform path filter", pathLabel, now)
			}
			if httpReq.Method == "CONNECT" {
				// Chain into inner TLS ClientHello after CONNECT headers (§3.3)
				e.consumeStreamPrefixLocked(f, httpReq.HeaderBytes)
				f.state = StatePostProxy
				rem := minInt(len(f.stream), contigLen-httpReq.HeaderBytes)
				if rem <= 0 {
					return e.releaseHeldKeepInspectingLocked(f, obs, pathLabel)
				}
				data = f.stream[:rem]
				contigLen = rem
				continue
			}
			f.state = StateAllowed
			return e.allowFlowLocked(f, obs, cRes.Normalized, cRes.Verdict, cRes.Reason, pathLabel, now)

		case StateSOCKS5Greeting:
			gLen, st := proto.ParseSOCKS5Greeting(data)
			if st == proto.StatusNeedMore {
				if obs {
					return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
				}
				return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
			}
			if st == proto.StatusNotApplicable {
				f.state = StateAllowed
				return e.allowFlowLocked(f, obs, "", lists.VerdictAllow, "socks5 server reply", pathLabel, now)
			}
			if st == proto.StatusMalformed {
				return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockMalformed, "malformed socks5 greeting", pathLabel, now)
			}
			e.consumeStreamPrefixLocked(f, gLen)
			f.state = StateSOCKS5Request
			rem := minInt(len(f.stream), contigLen-gLen)
			if rem <= 0 {
				return e.releaseHeldKeepInspectingLocked(f, obs, pathLabel)
			}
			data = f.stream[:rem]
			contigLen = rem
			continue

		case StateSOCKS5Request:
			if authLen, isAuth, authSt := proto.ParseSOCKS5Auth(data); isAuth {
				if authSt == proto.StatusNeedMore {
					if obs {
						return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
					}
					return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
				}
				e.consumeStreamPrefixLocked(f, authLen)
				rem := minInt(len(f.stream), contigLen-authLen)
				if rem <= 0 {
					return e.releaseHeldKeepInspectingLocked(f, obs, pathLabel)
				}
				data = f.stream[:rem]
				contigLen = rem
				continue
			}

			s5Req, st := proto.ParseSOCKS5Request(data)
			if st == proto.StatusNeedMore {
				if obs {
					return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
				}
				return Decision{Action: ActionHold, ProcessID: f.pid, Path: pathLabel}
			}
			if st == proto.StatusMalformed {
				return e.blockFlowLocked(f, pkt, obs, "", lists.VerdictBlockMalformed, "malformed socks5 request", pathLabel, now)
			}
			if !s5Req.IsIP {
				cRes := e.classifier.Classify(s5Req.Host)
				if cRes.Verdict.IsBlocked() {
					return e.blockFlowLocked(f, pkt, obs, cRes.Normalized, cRes.Verdict, cRes.Reason, pathLabel, now)
				}
				if !obs && e.classifier.IsMixedPlatform(cRes.Normalized) && pkt.DstIP != mixedFilterIP {
					return e.blockFlowLocked(f, pkt, obs, cRes.Normalized, lists.VerdictBlockMixedBypass, "socks5 bypass of mixed-platform path filter", pathLabel, now)
				}
			}
			// Chain to inner TLS ClientHello (especially critical for FakeIP ATYP 0x01/0x04) (§3.3)
			e.consumeStreamPrefixLocked(f, s5Req.BytesScanned)
			f.state = StatePostProxy
			rem := minInt(len(f.stream), contigLen-s5Req.BytesScanned)
			if rem <= 0 {
				return e.releaseHeldKeepInspectingLocked(f, obs, pathLabel)
			}
			data = f.stream[:rem]
			contigLen = rem
			continue
		}
	}
}

func (e *Engine) inspectCandidateBytes(buf []byte, isLoopback bool) *classify.Result {
	if proto.LooksLikeTLSHandshake(buf) {
		if res, st := proto.ParseTLSClientHello(buf); st == proto.StatusOK && res.SNI != "" {
			r := e.classifier.Classify(res.SNI)
			return &r
		}
	}
	if proto.LooksLikeHTTP(buf) {
		if req, st := proto.ParseHTTPRequest(buf); st == proto.StatusOK {
			r := e.classifier.Classify(req.Host)
			return &r
		}
	}
	if isLoopback && proto.LooksLikeSOCKS5(buf) {
		if req, st := proto.ParseSOCKS5Stream(buf); st == proto.StatusOK && !req.IsIP {
			r := e.classifier.Classify(req.Host)
			return &r
		}
	}
	return nil
}

func (e *Engine) consumeStreamPrefixLocked(f *tcpFlow, n int) {
	if n <= 0 || n >= len(f.stream) {
		f.stream = nil
		f.present = nil
		f.baseSeq += uint32(n)
		return
	}
	f.stream = append([]byte(nil), f.stream[n:]...)
	f.present = append([]bool(nil), f.present[n:]...)
	f.baseSeq += uint32(n)
}

// releaseHeldKeepInspectingLocked forwards validated proxy-stage packets immediately
// so multi-round-trip handshakes (SOCKS5 greeting, HTTP CONNECT) never deadlock (§3.3).
func (e *Engine) releaseHeldKeepInspectingLocked(f *tcpFlow, obs bool, pathLabel string) Decision {
	if obs {
		f.held = nil
		return Decision{Action: ActionPass, ProcessID: f.pid, Path: pathLabel}
	}
	held := f.held
	f.held = nil
	return Decision{
		Action:      ActionPass,
		HeldPackets: held,
		ProcessID:   f.pid,
		Path:        pathLabel,
	}
}

func (e *Engine) allowFlowLocked(f *tcpFlow, obs bool, domain string, verdict lists.Verdict, reason, pathLabel string, now time.Time) Decision {
	if domain != "" {
		e.recordLog(LogEntry{
			Timestamp: now,
			Domain:    domain,
			Verdict:   verdict.String(),
			Reason:    reason,
			Path:      pathLabel,
			ProcessID: f.pid,
			Blocked:   false,
			Observed:  obs,
		})
	}
	held := f.held
	f.held = nil
	f.stream = nil
	f.present = nil
	f.decoys = nil
	return Decision{
		Action:      ActionPass,
		HeldPackets: held,
		Domain:      domain,
		Verdict:     verdict,
		Reason:      reason,
		ProcessID:   f.pid,
		Path:        pathLabel,
	}
}

func (e *Engine) blockFlowLocked(f *tcpFlow, pkt proto.PacketInfo, obs bool, domain string, verdict lists.Verdict, reason, pathLabel string, now time.Time) Decision {
	f.state = StateBlocked
	e.recordLog(LogEntry{
		Timestamp: now,
		Domain:    domain,
		Verdict:   verdict.String(),
		Reason:    reason,
		Path:      pathLabel,
		ProcessID: f.pid,
		Blocked:   true,
		Observed:  obs,
	})
	f.held = nil
	f.stream = nil
	f.present = nil
	f.decoys = nil

	if obs {
		return Decision{Action: ActionPass, Domain: domain, Verdict: verdict, Reason: reason, ProcessID: f.pid, Path: pathLabel}
	}
	rst, err := proto.BuildTCPRSTReply(pkt)
	if err == nil {
		return Decision{Action: ActionBlockRST, ReplyPacket: rst, Domain: domain, Verdict: verdict, Reason: reason, ProcessID: f.pid, Path: pathLabel}
	}
	return Decision{Action: ActionBlockDrop, Domain: domain, Verdict: verdict, Reason: reason, ProcessID: f.pid, Path: pathLabel}
}

func (e *Engine) DeleteFlowIfOlder(t Tuple, createdBefore time.Time) {
	e.mu.Lock()
	if f, ok := e.flows[t]; ok && !f.createdAt.After(createdBefore) {
		delete(e.flows, t)
	}
	e.mu.Unlock()
}

func (e *Engine) PruneExpired(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, f := range e.flows {
		if now.Sub(f.lastSeen) > FlowIdleTTL {
			delete(e.flows, k)
		}
	}
}

func couldBeHTTPPrefix(b []byte) bool {
	s := strings.ToUpper(string(b))
	for _, m := range []string{"CONNECT ", "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "} {
		if strings.HasPrefix(m, s) {
			return true
		}
	}
	return false
}

func contiguousPrefixLen(present []bool) int {
	n := 0
	for n < len(present) && present[n] {
		n++
	}
	return n
}

func streamPreviewHex(stream []byte, present []bool, maxBytes int) string {
	if len(stream) == 0 {
		return ""
	}
	limit := minInt(len(stream), maxBytes)
	out := make([]byte, 0, limit*2)
	const hexChars = "0123456789abcdef"
	for i := 0; i < limit; i++ {
		if i < len(present) && !present[i] {
			out = append(out, '_', '_')
			continue
		}
		b := stream[i]
		out = append(out, hexChars[b>>4], hexChars[b&0x0F])
	}
	return string(out)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Helper for tests and DNS-over-TLS/opaque inspection
var _ = binary.BigEndian
