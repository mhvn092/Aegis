package proto

import (
	"encoding/binary"
	"net"
)

type SOCKS5Request struct {
	Command      byte
	AddressType  byte
	Host         string
	Port         uint16
	IsIP         bool
	BytesScanned int
}

// LooksLikeSOCKS5 checks the initial SOCKS5 version byte 0x05.
func LooksLikeSOCKS5(buf []byte) bool {
	return len(buf) > 0 && buf[0] == 0x05
}

// ParseSOCKS5Greeting parses only the initial client greeting (0x05, nmethods, methods...).
func ParseSOCKS5Greeting(buf []byte) (int, ParseStatus) {
	if len(buf) < 2 {
		if len(buf) == 1 && buf[0] == 0x05 {
			return 0, StatusNeedMore
		}
		return 0, StatusMalformed
	}
	if buf[0] != 0x05 {
		return 0, StatusMalformed
	}
	nMethods := int(buf[1])
	if nMethods == 0 {
		// Server-to-client SOCKS5 method selection reply (0x05 0x00) on loopback.
		return 0, StatusNotApplicable
	}
	greetingLen := 2 + nMethods
	if len(buf) < greetingLen {
		return 0, StatusNeedMore
	}
	return greetingLen, StatusOK
}

// ParseSOCKS5Auth parses optional RFC 1929 username/password subnegotiation (version 0x01).
func ParseSOCKS5Auth(buf []byte) (consumed int, isAuth bool, st ParseStatus) {
	if len(buf) == 0 {
		return 0, false, StatusNeedMore
	}
	if buf[0] != 0x01 {
		return 0, false, StatusOK
	}
	if len(buf) < 2 {
		return 0, true, StatusNeedMore
	}
	uLen := int(buf[1])
	if len(buf) < 2+uLen+1 {
		return 0, true, StatusNeedMore
	}
	pLen := int(buf[2+uLen])
	authLen := 2 + uLen + 1 + pLen
	if len(buf) < authLen {
		return 0, true, StatusNeedMore
	}
	return authLen, true, StatusOK
}

// ParseSOCKS5Request parses a SOCKS5 connection request after greeting/auth has been consumed.
func ParseSOCKS5Request(buf []byte) (SOCKS5Request, ParseStatus) {
	var req SOCKS5Request
	if len(buf) < 4 {
		if len(buf) >= 1 && buf[0] != 0x05 {
			return req, StatusMalformed
		}
		return req, StatusNeedMore
	}
	if buf[0] != 0x05 || buf[2] != 0x00 {
		return req, StatusMalformed
	}
	req.Command = buf[1]
	req.AddressType = buf[3]
	pos := 4

	switch req.AddressType {
	case 0x01: // IPv4
		if len(buf) < pos+4+2 {
			return req, StatusNeedMore
		}
		req.Host = net.IP(buf[pos : pos+4]).String()
		req.Port = binary.BigEndian.Uint16(buf[pos+4 : pos+6])
		req.IsIP = true
		req.BytesScanned = pos + 6
		return req, StatusOK
	case 0x03: // DomainName
		if len(buf) < pos+1 {
			return req, StatusNeedMore
		}
		dLen := int(buf[pos])
		pos++
		if dLen == 0 {
			return req, StatusMalformed
		}
		if len(buf) < pos+dLen+2 {
			return req, StatusNeedMore
		}
		req.Host = string(buf[pos : pos+dLen])
		req.Port = binary.BigEndian.Uint16(buf[pos+dLen : pos+dLen+2])
		req.IsIP = false
		req.BytesScanned = pos + dLen + 2
		return req, StatusOK
	case 0x04: // IPv6
		if len(buf) < pos+16+2 {
			return req, StatusNeedMore
		}
		req.Host = net.IP(buf[pos : pos+16]).String()
		req.Port = binary.BigEndian.Uint16(buf[pos+16 : pos+18])
		req.IsIP = true
		req.BytesScanned = pos + 18
		return req, StatusOK
	default:
		return req, StatusMalformed
	}
}

// ParseSOCKS5Stream parses a client's SOCKS5 greeting + connection request from a reassembled
// outbound TCP stream (loopback proxy path).
func ParseSOCKS5Stream(buf []byte) (SOCKS5Request, ParseStatus) {
	var req SOCKS5Request
	if len(buf) < 2 {
		if len(buf) == 1 && buf[0] == 0x05 {
			return req, StatusNeedMore
		}
		return req, StatusMalformed
	}
	if buf[0] != 0x05 {
		return req, StatusMalformed
	}

	nMethods := int(buf[1])
	if nMethods == 0 {
		return req, StatusMalformed
	}
	greetingLen := 2 + nMethods
	if len(buf) < greetingLen {
		return req, StatusNeedMore
	}

	// Next message from client after method negotiation (may be pipelined or arrive later).
	pos := greetingLen
	if len(buf) < pos+4 {
		return req, StatusNeedMore
	}

	// Could there be SOCKS5 username/password auth subnegotiation (0x01) before 0x05 request?
	// Handle optional RFC 1929 auth if client sent version 0x01 after greeting.
	if buf[pos] == 0x01 {
		if len(buf) < pos+2 {
			return req, StatusNeedMore
		}
		uLen := int(buf[pos+1])
		if len(buf) < pos+2+uLen+1 {
			return req, StatusNeedMore
		}
		pLen := int(buf[pos+2+uLen])
		authLen := 2 + uLen + 1 + pLen
		if len(buf) < pos+authLen {
			return req, StatusNeedMore
		}
		pos += authLen
		if len(buf) < pos+4 {
			return req, StatusNeedMore
		}
	}

	if buf[pos] != 0x05 {
		return req, StatusMalformed
	}
	req.Command = buf[pos+1]
	// buf[pos+2] is RSV (0x00)
	if buf[pos+2] != 0x00 {
		return req, StatusMalformed
	}
	req.AddressType = buf[pos+3]
	pos += 4

	switch req.AddressType {
	case 0x01: // IPv4
		if len(buf) < pos+4+2 {
			return req, StatusNeedMore
		}
		req.Host = net.IP(buf[pos : pos+4]).String()
		req.Port = binary.BigEndian.Uint16(buf[pos+4 : pos+6])
		req.IsIP = true
		req.BytesScanned = pos + 6
		return req, StatusOK
	case 0x03: // DomainName
		if len(buf) < pos+1 {
			return req, StatusNeedMore
		}
		dLen := int(buf[pos])
		pos++
		if dLen == 0 || len(buf) < pos+dLen+2 {
			if dLen == 0 {
				return req, StatusMalformed
			}
			return req, StatusNeedMore
		}
		req.Host = string(buf[pos : pos+dLen])
		req.Port = binary.BigEndian.Uint16(buf[pos+dLen : pos+dLen+2])
		req.IsIP = false
		req.BytesScanned = pos + dLen + 2
		return req, StatusOK
	case 0x04: // IPv6
		if len(buf) < pos+16+2 {
			return req, StatusNeedMore
		}
		req.Host = net.IP(buf[pos : pos+16]).String()
		req.Port = binary.BigEndian.Uint16(buf[pos+16 : pos+18])
		req.IsIP = true
		req.BytesScanned = pos + 18
		return req, StatusOK
	default:
		return req, StatusMalformed
	}
}
