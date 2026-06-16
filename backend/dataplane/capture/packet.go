// Package capture — shared packet parsing for all capture modes.
// Provides parsePacket() and L7 metadata extraction (SNI, HTTP, DNS).

package capture

// parsePacket decodes a raw Ethernet frame into a PacketInfo.
func parsePacket(data []byte) *PacketInfo {
	if len(data) < 14 {
		return nil
	}
	pkt := &PacketInfo{PayloadLen: len(data)}

	// Ethernet header.
	copy(pkt.SrcMAC[:], data[6:12])
	copy(pkt.DstMAC[:], data[0:6])
	etherType := uint16(data[12])<<8 | uint16(data[13])
	pkt.EtherType = etherType
	offset := 14

	// VLAN tag (802.1Q).
	if etherType == 0x8100 && offset+4 <= len(data) {
		pkt.VLANID = uint16(data[offset])<<8 | uint16(data[offset+1])&0x0FFF
		etherType = uint16(data[offset+2])<<8 | uint16(data[offset+3])
		offset += 4
		pkt.EtherType = etherType
	}

	// IPv4.
	if etherType == 0x0800 && offset+20 <= len(data) {
		ip := data[offset:]
		ihl := (ip[0] & 0x0F) * 4
		if int(ihl) < 20 || offset+int(ihl) > len(data) {
			return pkt
		}
		// Store IPv4 as IPv4-mapped IPv6 (::ffff:a.b.c.d) so Go net.IP formats it correctly.
		pkt.SrcIP[10] = 0xFF
		pkt.SrcIP[11] = 0xFF
		copy(pkt.SrcIP[12:], ip[12:16])
		pkt.DstIP[10] = 0xFF
		pkt.DstIP[11] = 0xFF
		copy(pkt.DstIP[12:], ip[16:20])
		pkt.IPProto = ip[9]
		offset += int(ihl)

		// TCP.
		if pkt.IPProto == 6 && offset+20 <= len(data) {
			pkt.SrcPort = uint16(data[offset])<<8 | uint16(data[offset+1])
			pkt.DstPort = uint16(data[offset+2])<<8 | uint16(data[offset+3])
			pkt.TCPFlags = data[offset+13]
			hdrLen := (data[offset+12] >> 4) * 4
			payOff := offset + int(hdrLen)
			if payOff <= len(data) {
				pkt.Payload = data[payOff:]
				pkt.PayloadLen = len(data) - payOff
			}
			extractSNI(pkt)
			extractHTTP(pkt)
		} else if pkt.IPProto == 17 && offset+8 <= len(data) {
			// UDP.
			pkt.SrcPort = uint16(data[offset])<<8 | uint16(data[offset+1])
			pkt.DstPort = uint16(data[offset+2])<<8 | uint16(data[offset+3])
			payOff := offset + 8
			if payOff <= len(data) {
				pkt.Payload = data[payOff:]
				pkt.PayloadLen = len(data) - payOff
			}
			if pkt.DstPort == 53 || pkt.SrcPort == 53 {
				extractDNS(pkt)
			}
		}
	}

	// IPv6.
	if etherType == 0x86DD && offset+40 <= len(data) {
		ip6 := data[offset:]
		copy(pkt.SrcIP[:], ip6[8:24])
		copy(pkt.DstIP[:], ip6[24:40])
		pkt.IPProto = ip6[6]
		offset += 40

		if pkt.IPProto == 6 && offset+20 <= len(data) {
			pkt.SrcPort = uint16(data[offset])<<8 | uint16(data[offset+1])
			pkt.DstPort = uint16(data[offset+2])<<8 | uint16(data[offset+3])
			pkt.TCPFlags = data[offset+13]
			hdrLen := (data[offset+12] >> 4) * 4
			payOff := offset + int(hdrLen)
			if payOff <= len(data) {
				pkt.Payload = data[payOff:]
				pkt.PayloadLen = len(data) - payOff
			}
			extractSNI(pkt)
			extractHTTP(pkt)
		} else if pkt.IPProto == 17 && offset+8 <= len(data) {
			pkt.SrcPort = uint16(data[offset])<<8 | uint16(data[offset+1])
			pkt.DstPort = uint16(data[offset+2])<<8 | uint16(data[offset+3])
			payOff := offset + 8
			if payOff <= len(data) {
				pkt.Payload = data[payOff:]
				pkt.PayloadLen = len(data) - payOff
			}
			if pkt.DstPort == 53 || pkt.SrcPort == 53 {
				extractDNS(pkt)
			}
		}
	}

	return pkt
}

// ─── TLS SNI Extraction ──────────────────────────────────────────────

func extractSNI(pkt *PacketInfo) {
	pay := pkt.Payload
	if len(pay) < 5 || pay[0] != 0x16 {
		return
	}
	recLen := int(pay[3])<<8 | int(pay[4])
	if recLen+5 > len(pay) {
		return // TLS record is fragmented — SNI will be in next packet
	}
	hs := pay[5:]
	if len(hs) < 4 {
		return
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen+4 > len(hs) {
		return
	}
	ch := hs[4:]
	if len(ch) < 41 {
		return
	}
	sidLen := int(ch[34])
	off := 35 + sidLen
	if off+2 > len(ch) {
		return
	}
	csLen := int(ch[off])<<8 | int(ch[off+1])
	off += 2 + csLen
	if off+1 > len(ch) {
		return
	}
	compLen := int(ch[off])
	off += 1 + compLen
	if off+2 > len(ch) {
		return
	}
	extLen := int(ch[off])<<8 | int(ch[off+1])
	off += 2
	end := off + extLen
	if end > len(ch) {
		return
	}

	for off+4 <= end {
		extType := int(ch[off])<<8 | int(ch[off+1])
		extDataLen := int(ch[off+2])<<8 | int(ch[off+3])
		off += 4
		if extType == 0x0000 && extDataLen > 5 && off+extDataLen <= end {
			// SNI list entry.
			if off+7 <= end && ch[off+2] == 0x00 {
				nameLen := int(ch[off+3])<<8 | int(ch[off+4])
				if nameLen > 0 && off+5+nameLen <= end {
					pkt.SNI = string(ch[off+5 : off+5+nameLen])
				}
			}
		}
		off += extDataLen
	}
}

// ─── HTTP Metadata Extraction ────────────────────────────────────────

func extractHTTP(pkt *PacketInfo) {
	pay := pkt.Payload
	if len(pay) < 10 {
		return
	}

	isHTTP := false
	methods := []string{"GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ", "CONNECT "}
	for _, m := range methods {
		if len(pay) >= len(m) && string(pay[:len(m)]) == m {
			isHTTP = true
			pkt.HTTPMethod = m[:len(m)-1]
			break
		}
	}
	if !isHTTP && len(pay) >= 4 && string(pay[:4]) == "HTTP" {
		isHTTP = true
	}
	if !isHTTP {
		return
	}

	// Parse URI from first line.
	eol := 0
	for i := 0; i < len(pay); i++ {
		if pay[i] == '\r' || pay[i] == '\n' {
			eol = i
			break
		}
	}
	if eol > 0 && pkt.HTTPMethod != "" {
		firstLine := string(pay[:eol])
		methodLen := len(pkt.HTTPMethod) + 1
		if len(firstLine) > methodLen {
			uriEnd := len(firstLine)
			for j := methodLen; j < len(firstLine); j++ {
				if firstLine[j] == ' ' {
					uriEnd = j
					break
				}
			}
			if uriEnd > methodLen {
				pkt.HTTPURI = firstLine[methodLen:uriEnd]
			}
		}
	}

	// Extract Host header.
	if pkt.HTTPHost == "" {
		pkt.HTTPHost = extractHeaderVal(pay, "Host:")
	}
}

func extractHeaderVal(data []byte, header string) string {
	lower := toLowerBytes(data)
	hdr := toLowerStr(header)
	idx := indexOf(string(lower), hdr)
	if idx < 0 {
		return ""
	}
	start := idx + len(header)
	for start < len(data) && (data[start] == ' ' || data[start] == '\t') {
		start++
	}
	end := start
	for end < len(data) && data[end] != '\r' && data[end] != '\n' {
		end++
	}
	if end > start {
		return string(data[start:end])
	}
	return ""
}

// ─── DNS Query Extraction ────────────────────────────────────────────

func extractDNS(pkt *PacketInfo) {
	pay := pkt.Payload
	if len(pay) < 12 {
		return
	}
	qdcount := int(pay[4])<<8 | int(pay[5])
	if qdcount == 0 {
		return
	}

	pos := 12
	var domain []byte
	for pos < len(pay) {
		labLen := int(pay[pos])
		if labLen == 0 {
			break
		}
		if labLen&0xC0 == 0xC0 {
			pos += 2
			goto dnsDone
		}
		pos++
		if pos+labLen > len(pay) {
			return
		}
		if len(domain) > 0 {
			domain = append(domain, '.')
		}
		domain = append(domain, pay[pos:pos+labLen]...)
		pos += labLen
	}
dnsDone:
	if len(domain) > 0 {
		pkt.DNSQuery = string(domain)
		if pos+4 <= len(pay) {
			qtype := uint16(pay[pos])<<8 | uint16(pay[pos+1])
			switch qtype {
			case 1:
				pkt.DNSType = "A"
			case 28:
				pkt.DNSType = "AAAA"
			case 15:
				pkt.DNSType = "MX"
			case 16:
				pkt.DNSType = "TXT"
			case 5:
				pkt.DNSType = "CNAME"
			default:
				pkt.DNSType = "OTHER"
			}
		}
	}
}

// ─── Helpers ─────────────────────────────────────────────────────────

func toLowerBytes(b []byte) []byte {
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return b
}

func toLowerStr(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		b[i] = c
	}
	return string(b)
}

func indexOf(s, substr string) int {
	if len(substr) == 0 {
		return 0
	}
	if len(substr) > len(s) {
		return -1
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			sc := s[i+j]
			pc := substr[j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 32
			}
			if pc >= 'A' && pc <= 'Z' {
				pc += 32
			}
			if sc != pc {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
