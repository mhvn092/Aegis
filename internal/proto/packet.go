package proto

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ProtoTCP uint8 = 6
	ProtoUDP uint8 = 17
)

// PacketInfo holds parsed L3/L4 metadata and payload slice for an IPv4/IPv6 packet.
type PacketInfo struct {
	Version    uint8
	Proto      uint8
	TTL        uint8
	SrcIP      netip.Addr
	DstIP      netip.Addr
	SrcPort    uint16
	DstPort    uint16
	TCPSeq     uint32
	TCPAck     uint32
	TCPFlags   byte
	L3Len      int
	L4Len      int
	Payload    []byte
	Raw        []byte
}

func ParseIPPacket(raw []byte) (PacketInfo, error) {
	var p PacketInfo
	if len(raw) < 20 {
		return p, errors.New("packet too short")
	}
	p.Raw = raw
	p.Version = raw[0] >> 4

	switch p.Version {
	case 4:
		ihl := int(raw[0]&0x0F) * 4
		if ihl < 20 || len(raw) < ihl {
			return p, errors.New("invalid ipv4 ihl")
		}
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if totalLen < ihl || totalLen > len(raw) {
			totalLen = len(raw)
		}
		p.TTL = raw[8]
		p.Proto = raw[9]
		p.SrcIP = netip.AddrFrom4([4]byte(raw[12:16]))
		p.DstIP = netip.AddrFrom4([4]byte(raw[16:20]))
		p.L3Len = ihl
		return parseL4(p, raw[ihl:totalLen])

	case 6:
		if len(raw) < 40 {
			return p, errors.New("ipv6 header too short")
		}
		p.TTL = raw[7]
		nextHdr := raw[6]
		p.SrcIP = netip.AddrFrom16([16]byte(raw[8:24]))
		p.DstIP = netip.AddrFrom16([16]byte(raw[24:40]))
		pos := 40
		// Walk common IPv6 extension headers
		for i := 0; i < 6; i++ {
			if nextHdr == ProtoTCP || nextHdr == ProtoUDP {
				break
			}
			switch nextHdr {
			case 0, 43, 60: // Hop-by-hop, Routing, DestOpts
				if pos+2 > len(raw) {
					return p, errors.New("truncated ipv6 ext")
				}
				nextHdr = raw[pos]
				extLen := (int(raw[pos+1]) + 1) * 8
				if pos+extLen > len(raw) {
					return p, errors.New("invalid ipv6 ext len")
				}
				pos += extLen
			case 44: // Fragment
				if pos+8 > len(raw) {
					return p, errors.New("truncated ipv6 frag")
				}
				nextHdr = raw[pos]
				pos += 8
			default:
				p.Proto = nextHdr
				p.L3Len = pos
				return p, nil
			}
		}
		p.Proto = nextHdr
		p.L3Len = pos
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		end := 40 + payloadLen
		if end > len(raw) || end < pos {
			end = len(raw)
		}
		return parseL4(p, raw[pos:end])

	default:
		return p, errors.New("unsupported ip version")
	}
}

func parseL4(p PacketInfo, l4 []byte) (PacketInfo, error) {
	switch p.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return p, errors.New("tcp header too short")
		}
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || dataOff > len(l4) {
			return p, errors.New("invalid tcp data offset")
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		p.TCPSeq = binary.BigEndian.Uint32(l4[4:8])
		p.TCPAck = binary.BigEndian.Uint32(l4[8:12])
		p.TCPFlags = l4[13]
		p.L4Len = dataOff
		p.Payload = l4[dataOff:]
		return p, nil

	case ProtoUDP:
		if len(l4) < 8 {
			return p, errors.New("udp header too short")
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		p.DstPort = binary.BigEndian.Uint16(l4[2:4])
		udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
		if udpLen < 8 || udpLen > len(l4) {
			udpLen = len(l4)
		}
		p.L4Len = 8
		p.Payload = l4[8:udpLen]
		return p, nil

	default:
		return p, nil
	}
}

// IsQUICLongHeader detects QUIC v1/v2 Initial/Long Header UDP packets (§3.4).
func IsQUICLongHeader(payload []byte) bool {
	if len(payload) < 5 {
		return false
	}
	// Long header bit (0x80) + Fixed bit (0x40) => 0xC0 mask
	if (payload[0] & 0xC0) != 0xC0 {
		return false
	}
	ver := binary.BigEndian.Uint32(payload[1:5])
	// QUIC v1 (0x00000001), QUIC v2 (0x6b3343cf), version negotiation (0x00000000), or draft-29..34
	return ver == 0x00000001 || ver == 0x6b3343cf || ver == 0x00000000 || (ver&0xffffff00) == 0xff000000
}

// BuildTCPRSTReply constructs an inbound-directed TCP RST+ACK packet toward the local sender
// so the browser/proxy fails the blocked connection immediately (§3.3).
func BuildTCPRSTReply(orig PacketInfo) ([]byte, error) {
	if orig.Proto != ProtoTCP {
		return nil, errors.New("not tcp")
	}
	seq := orig.TCPAck
	ack := orig.TCPSeq + uint32(len(orig.Payload))
	if (orig.TCPFlags & 0x02) != 0 { // SYN
		ack++
	}
	return buildTCPPacket(orig.DstIP, orig.SrcIP, orig.DstPort, orig.SrcPort, seq, ack, 0x14 /* RST|ACK */, nil)
}

// BuildTCPPayloadReply constructs an inbound TCP PSH+ACK packet carrying payload (e.g. TCP DNS reply).
func BuildTCPPayloadReply(orig PacketInfo, payload []byte) ([]byte, error) {
	if orig.Proto != ProtoTCP {
		return nil, errors.New("not tcp")
	}
	seq := orig.TCPAck
	ack := orig.TCPSeq + uint32(len(orig.Payload))
	return buildTCPPacket(orig.DstIP, orig.SrcIP, orig.DstPort, orig.SrcPort, seq, ack, 0x18 /* PSH|ACK */, payload)
}

// BuildUDPReply constructs an inbound-directed UDP packet swapping src/dst of orig.
func BuildUDPReply(orig PacketInfo, payload []byte) ([]byte, error) {
	if orig.Proto != ProtoUDP {
		return nil, errors.New("not udp")
	}
	udpLen := 8 + len(payload)
	if orig.DstIP.Is4() && orig.SrcIP.Is4() {
		totalLen := 20 + udpLen
		pkt := make([]byte, totalLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
		binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
		pkt[6] = 0x40
		pkt[8] = 64
		pkt[9] = ProtoUDP
		s4 := orig.DstIP.As4()
		d4 := orig.SrcIP.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], ip4Checksum(pkt[:20]))

		l4 := pkt[20:]
		binary.BigEndian.PutUint16(l4[0:2], orig.DstPort)
		binary.BigEndian.PutUint16(l4[2:4], orig.SrcPort)
		binary.BigEndian.PutUint16(l4[4:6], uint16(udpLen))
		copy(l4[8:], payload)
		cs := pseudo4Checksum(s4, d4, ProtoUDP, l4)
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(l4[6:8], cs)
		return pkt, nil
	}

	if orig.DstIP.Is6() && orig.SrcIP.Is6() {
		totalLen := 40 + udpLen
		pkt := make([]byte, totalLen)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
		pkt[6] = ProtoUDP
		pkt[7] = 64
		s6 := orig.DstIP.As16()
		d6 := orig.SrcIP.As16()
		copy(pkt[8:24], s6[:])
		copy(pkt[24:40], d6[:])

		l4 := pkt[40:]
		binary.BigEndian.PutUint16(l4[0:2], orig.DstPort)
		binary.BigEndian.PutUint16(l4[2:4], orig.SrcPort)
		binary.BigEndian.PutUint16(l4[4:6], uint16(udpLen))
		copy(l4[8:], payload)
		cs := pseudo6Checksum(s6, d6, ProtoUDP, l4)
		if cs == 0 {
			cs = 0xFFFF
		}
		binary.BigEndian.PutUint16(l4[6:8], cs)
		return pkt, nil
	}
	return nil, errors.New("mismatched ip versions")
}

func buildTCPPacket(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) ([]byte, error) {
	tcpLen := 20 + len(payload)
	if srcIP.Is4() && dstIP.Is4() {
		totalLen := 20 + tcpLen
		pkt := make([]byte, totalLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
		binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
		pkt[6] = 0x40
		pkt[8] = 64
		pkt[9] = ProtoTCP
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], ip4Checksum(pkt[:20]))

		l4 := pkt[20:]
		writeTCPHeader(l4, srcPort, dstPort, seq, ack, flags, payload)
		binary.BigEndian.PutUint16(l4[16:18], pseudo4Checksum(s4, d4, ProtoTCP, l4))
		return pkt, nil
	}

	if srcIP.Is6() && dstIP.Is6() {
		totalLen := 40 + tcpLen
		pkt := make([]byte, totalLen)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
		pkt[6] = ProtoTCP
		pkt[7] = 64
		s6 := srcIP.As16()
		d6 := dstIP.As16()
		copy(pkt[8:24], s6[:])
		copy(pkt[24:40], d6[:])

		l4 := pkt[40:]
		writeTCPHeader(l4, srcPort, dstPort, seq, ack, flags, payload)
		binary.BigEndian.PutUint16(l4[16:18], pseudo6Checksum(s6, d6, ProtoTCP, l4))
		return pkt, nil
	}
	return nil, errors.New("mismatched ip versions")
}

func writeTCPHeader(l4 []byte, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) {
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint32(l4[4:8], seq)
	binary.BigEndian.PutUint32(l4[8:12], ack)
	l4[12] = 0x50 // 5 * 4 = 20 bytes
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], 0)
	copy(l4[20:], payload)
}

func ip4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudo4Checksum(src, dst [4]byte, proto uint8, l4 []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(proto) + uint32(len(l4))
	return finishChecksum(sum, l4)
}

func pseudo6Checksum(src, dst [16]byte, proto uint8, l4 []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += uint32(proto) + uint32(len(l4))
	return finishChecksum(sum, l4)
}

func finishChecksum(sum uint32, data []byte) uint16 {
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
