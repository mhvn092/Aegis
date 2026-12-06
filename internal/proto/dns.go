package proto

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
)

const (
	DNSTypeA     uint16 = 1
	DNSTypeAAAA  uint16 = 28
	DNSTypeSVCB  uint16 = 64
	DNSTypeHTTPS uint16 = 65

	DNSRCodeNoError  uint8 = 0
	DNSRCodeNXDomain uint8 = 3
)

type DNSQuery struct {
	TxID        uint16
	Flags       uint16
	QName       string
	QType       uint16
	QClass      uint16
	QuestionEnd int // byte offset in raw DNS message (without TCP 2-byte prefix)
	Msg         []byte
}

func ParseDNSQuery(payload []byte, isTCP bool) (DNSQuery, error) {
	var q DNSQuery
	msg := payload
	if isTCP {
		if len(payload) < 2 {
			return q, errors.New("short tcp dns frame")
		}
		msgLen := int(binary.BigEndian.Uint16(payload[0:2]))
		if msgLen < 12 || len(payload) < 2+msgLen {
			return q, errors.New("incomplete tcp dns message")
		}
		msg = payload[2 : 2+msgLen]
	}

	if len(msg) < 12 {
		return q, errors.New("dns header too short")
	}
	q.TxID = binary.BigEndian.Uint16(msg[0:2])
	q.Flags = binary.BigEndian.Uint16(msg[2:4])
	if (q.Flags & 0x8000) != 0 {
		return q, errors.New("not a dns query")
	}
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return q, errors.New("no dns questions")
	}

	name, nextPos, err := parseDNSName(msg, 12)
	if err != nil {
		return q, err
	}
	if nextPos+4 > len(msg) {
		return q, errors.New("truncated dns question tail")
	}

	q.QName = name
	q.QType = binary.BigEndian.Uint16(msg[nextPos : nextPos+2])
	q.QClass = binary.BigEndian.Uint16(msg[nextPos+2 : nextPos+4])
	q.QuestionEnd = nextPos + 4
	q.Msg = msg
	return q, nil
}

func parseDNSName(msg []byte, start int) (string, int, error) {
	pos := start
	var labels []string
	jumps := 0
	endPos := -1

	for {
		if pos >= len(msg) {
			return "", 0, errors.New("truncated dns name")
		}
		l := int(msg[pos])
		if l == 0 {
			if endPos < 0 {
				endPos = pos + 1
			}
			break
		}
		// Compression pointer
		if (l & 0xC0) == 0xC0 {
			if pos+1 >= len(msg) {
				return "", 0, errors.New("truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3FFF)
			if ptr >= len(msg) || jumps > 8 {
				return "", 0, errors.New("invalid dns pointer")
			}
			if endPos < 0 {
				endPos = pos + 2
			}
			pos = ptr
			jumps++
			continue
		}
		if (l & 0xC0) != 0 {
			return "", 0, errors.New("invalid dns label bits")
		}
		pos++
		if pos+l > len(msg) || l > 63 {
			return "", 0, errors.New("invalid dns label length")
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
		if len(labels) > 127 {
			return "", 0, errors.New("too many dns labels")
		}
	}

	return strings.Join(labels, "."), endPos, nil
}

// ForgeDNSReply builds a DNS response for query q.
// If answerIPv4 or answerIPv6 is non-nil (for SafeSearch A/AAAA), appends an answer RR.
// Otherwise returns NXDOMAIN (rcode=3) or empty NOERROR (rcode=0, for TYPE 65/64 stripping).
func ForgeDNSReply(q DNSQuery, isTCP bool, rcode uint8, answerIPv4 net.IP, answerIPv6 net.IP) ([]byte, error) {
	if q.QuestionEnd < 12 || q.QuestionEnd > len(q.Msg) {
		return nil, errors.New("invalid dns query bounds")
	}

	question := q.Msg[12:q.QuestionEnd]
	var answer []byte

	if rcode == DNSRCodeNoError {
		if q.QType == DNSTypeA && answerIPv4 != nil {
			ip4 := answerIPv4.To4()
			if ip4 != nil {
				answer = make([]byte, 16)
				binary.BigEndian.PutUint16(answer[0:2], 0xC00C) // pointer to QNAME at offset 12
				binary.BigEndian.PutUint16(answer[2:4], DNSTypeA)
				binary.BigEndian.PutUint16(answer[4:6], 1)  // IN
				binary.BigEndian.PutUint32(answer[6:10], 60) // TTL 60s
				binary.BigEndian.PutUint16(answer[10:12], 4)
				copy(answer[12:16], ip4)
			}
		} else if q.QType == DNSTypeAAAA && answerIPv6 != nil {
			ip6 := answerIPv6.To16()
			if ip6 != nil && answerIPv6.To4() == nil {
				answer = make([]byte, 28)
				binary.BigEndian.PutUint16(answer[0:2], 0xC00C)
				binary.BigEndian.PutUint16(answer[2:4], DNSTypeAAAA)
				binary.BigEndian.PutUint16(answer[4:6], 1)
				binary.BigEndian.PutUint32(answer[6:10], 60)
				binary.BigEndian.PutUint16(answer[10:12], 16)
				copy(answer[12:28], ip6)
			}
		}
	}

	msgLen := 12 + len(question) + len(answer)
	out := make([]byte, msgLen)
	binary.BigEndian.PutUint16(out[0:2], q.TxID)

	// QR=1, preserve RD, set RA=1, set RCODE
	rd := q.Flags & 0x0100
	respFlags := uint16(0x8000) | rd | 0x0080 | uint16(rcode&0x0F)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1
	if len(answer) > 0 {
		binary.BigEndian.PutUint16(out[6:8], 1) // ANCOUNT=1
	}
	copy(out[12:], question)
	if len(answer) > 0 {
		copy(out[12+len(question):], answer)
	}

	if isTCP {
		framed := make([]byte, 2+len(out))
		binary.BigEndian.PutUint16(framed[0:2], uint16(len(out)))
		copy(framed[2:], out)
		return framed, nil
	}
	return out, nil
}
