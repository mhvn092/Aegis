package proto

import (
	"encoding/binary"
	"errors"
)

type ParseStatus uint8

const (
	StatusNeedMore ParseStatus = iota
	StatusOK
	StatusMalformed
	StatusNotApplicable
)

type TLSResult struct {
	SNI          string
	HasECH       bool
	RecordLength int
}

// LooksLikeTLSHandshake reports whether buf begins with (or is a prefix of)
// a TLS Handshake record (content type 0x16, version 0x03 0x00..0x04).
func LooksLikeTLSHandshake(buf []byte) bool {
	if len(buf) == 0 {
		return false
	}
	if buf[0] != 0x16 {
		return false
	}
	if len(buf) >= 2 && buf[1] != 0x03 {
		return false
	}
	if len(buf) >= 3 && buf[2] > 0x04 {
		return false
	}
	return true
}

// ParseTLSClientHello reassembles one or more TLS handshake records from buf
// and extracts the Server Name Indication (extension 0x0000) and ECH presence (0xfe0d).
// Designed to resist multi-segment ClientHellos, Chrome PQ handshakes, and 1-byte splits.
func ParseTLSClientHello(buf []byte) (TLSResult, ParseStatus) {
	if len(buf) < 5 {
		if !LooksLikeTLSHandshake(buf) {
			return TLSResult{}, StatusMalformed
		}
		return TLSResult{}, StatusNeedMore
	}

	// Reassemble TLS Handshake record payloads (handles TLS record-level fragmentation).
	var handshakeBuf []byte
	offset := 0
	for offset < len(buf) {
		if offset+5 > len(buf) {
			// Incomplete next record header; if we don't have a complete ClientHello yet, need more.
			break
		}
		recType := buf[offset]
		maj, min := buf[offset+1], buf[offset+2]
		if recType != 0x16 || maj != 0x03 || min > 0x04 {
			if len(handshakeBuf) == 0 {
				return TLSResult{}, StatusMalformed
			}
			break
		}
		recLen := int(binary.BigEndian.Uint16(buf[offset+3 : offset+5]))
		if recLen == 0 || recLen > 16384 {
			return TLSResult{}, StatusMalformed
		}
		if offset+5+recLen > len(buf) {
			return TLSResult{}, StatusNeedMore
		}
		handshakeBuf = append(handshakeBuf, buf[offset+5:offset+5+recLen]...)
		offset += 5 + recLen

		// Check if we have the full ClientHello handshake message header + body.
		if len(handshakeBuf) >= 4 {
			if handshakeBuf[0] != 0x01 { // HandshakeType: ClientHello (1)
				switch handshakeBuf[0] {
				case 0x02, 0x04, 0x08, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x14:
					return TLSResult{}, StatusNotApplicable
				default:
					return TLSResult{}, StatusMalformed
				}
			}
			hsLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
			if hsLen > 16384 || hsLen < 34 {
				return TLSResult{}, StatusMalformed
			}
			if len(handshakeBuf) >= 4+hsLen {
				res, err := parseClientHelloBody(handshakeBuf[4 : 4+hsLen])
				if err != nil {
					return TLSResult{}, StatusMalformed
				}
				res.RecordLength = offset
				return res, StatusOK
			}
		}
		if len(handshakeBuf) > 16384 {
			return TLSResult{}, StatusMalformed
		}
	}

	return TLSResult{}, StatusNeedMore
}

func parseClientHelloBody(b []byte) (TLSResult, error) {
	var res TLSResult
	// ClientVersion (2) + Random (32) = 34 bytes
	if len(b) < 35 {
		return res, errors.New("truncated client hello")
	}
	pos := 34

	// SessionID
	sessLen := int(b[pos])
	pos++
	if pos+sessLen > len(b) || sessLen > 32 {
		return res, errors.New("invalid session id")
	}
	pos += sessLen

	// CipherSuites
	if pos+2 > len(b) {
		return res, errors.New("missing cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(b) {
		return res, errors.New("invalid cipher suites")
	}
	pos += csLen

	// CompressionMethods
	if pos+1 > len(b) {
		return res, errors.New("missing compression")
	}
	compLen := int(b[pos])
	pos++
	if compLen < 1 || pos+compLen > len(b) {
		return res, errors.New("invalid compression")
	}
	pos += compLen

	// Extensions (optional, though standard in TLS 1.2+)
	if pos == len(b) {
		return res, nil
	}
	if pos+2 > len(b) {
		return res, errors.New("truncated extensions len")
	}
	extTotalLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(b) {
		return res, errors.New("truncated extensions body")
	}
	extEnd := pos + extTotalLen

	for pos < extEnd {
		if pos+4 > extEnd {
			return res, errors.New("truncated extension header")
		}
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return res, errors.New("truncated extension payload")
		}
		extData := b[pos : pos+extLen]
		pos += extLen

		switch extType {
		case 0x0000: // server_name
			sni, err := parseSNIExtension(extData)
			if err != nil {
				return res, err
			}
			if sni != "" {
				res.SNI = sni
			}
		case 0xfe0d: // encrypted_client_hello
			res.HasECH = true
		}
	}
	return res, nil
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New("empty sni extension")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return "", errors.New("truncated sni list")
	}
	pos := 2
	end := 2 + listLen
	for pos < end {
		if pos+3 > end {
			return "", errors.New("truncated sni entry")
		}
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end || nameLen == 0 {
			return "", errors.New("invalid sni entry length")
		}
		name := string(data[pos : pos+nameLen])
		pos += nameLen
		if nameType == 0x00 { // host_name
			return name, nil
		}
	}
	return "", nil
}
