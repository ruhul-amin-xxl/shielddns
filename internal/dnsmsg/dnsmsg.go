package dnsmsg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// DNS record types.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeOPT   uint16 = 41
	TypeHTTPS uint16 = 65
	TypeANY   uint16 = 255
)

// DNS classes.
const (
	ClassIN uint16 = 1
)

// DNS response codes.
const (
	RCodeNoError  uint16 = 0
	RCodeFormErr  uint16 = 1
	RCodeServFail uint16 = 2
	RCodeNXDomain uint16 = 3
	RCodeNotImp   uint16 = 4
	RCodeRefused  uint16 = 5
)

// Header flags bitmasks.
const (
	FlagQR uint16 = 1 << 15
	FlagAA uint16 = 1 << 10
	FlagTC uint16 = 1 << 9
	FlagRD uint16 = 1 << 8
	FlagRA uint16 = 1 << 7
)

// Header is a 12-byte RFC-1035 DNS header.
type Header struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// RCode returns the 4-bit response code from Flags.
func (h Header) RCode() uint16 { return h.Flags & 0x000F }

// IsResponse reports whether QR=1.
func (h Header) IsResponse() bool { return h.Flags&FlagQR != 0 }

// Question represents a single DNS question entry.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// RR represents a single DNS Resource Record.
type RR struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RData    []byte
	Target   string // Decoded domain name for CNAME/NS/PTR/MX/SOA(MNAME) when parsed
	SOARName string // Decoded RNAME for SOA records
	SOATail  []byte // 20-byte SOA numeric timers
	IP       net.IP // Decoded IP for A/AAAA when parsed
	TXTs     []string
	Priority uint16 // MX priority
}

// Message is a full parsed DNS message.
type Message struct {
	Header      Header
	Questions   []Question
	Answers     []RR
	Authorities []RR
	Additionals []RR
}

// Parse decodes a raw RFC-1035 DNS wire packet safely.
func Parse(raw []byte) (*Message, error) {
	if len(raw) < 12 {
		return nil, errors.New("dns packet shorter than 12-byte header")
	}

	m := &Message{
		Header: Header{
			ID:      binary.BigEndian.Uint16(raw[0:2]),
			Flags:   binary.BigEndian.Uint16(raw[2:4]),
			QDCount: binary.BigEndian.Uint16(raw[4:6]),
			ANCount: binary.BigEndian.Uint16(raw[6:8]),
			NSCount: binary.BigEndian.Uint16(raw[8:10]),
			ARCount: binary.BigEndian.Uint16(raw[10:12]),
		},
	}

	off := 12
	var err error

	if m.Header.QDCount > 64 || m.Header.ANCount > 512 || m.Header.NSCount > 256 || m.Header.ARCount > 256 {
		return nil, errors.New("dns section count exceeds safe bounds")
	}

	m.Questions = make([]Question, 0, m.Header.QDCount)
	for i := uint16(0); i < m.Header.QDCount; i++ {
		var name string
		name, off, err = readName(raw, off)
		if err != nil {
			return nil, fmt.Errorf("question %d name: %w", i, err)
		}
		if off+4 > len(raw) {
			return nil, errors.New("truncated question section")
		}
		q := Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(raw[off : off+2]),
			Class: binary.BigEndian.Uint16(raw[off+2 : off+4]),
		}
		off += 4
		m.Questions = append(m.Questions, q)
	}

	m.Answers, off, err = parseRRs(raw, off, m.Header.ANCount)
	if err != nil {
		return nil, fmt.Errorf("answers: %w", err)
	}
	m.Authorities, off, err = parseRRs(raw, off, m.Header.NSCount)
	if err != nil {
		return nil, fmt.Errorf("authorities: %w", err)
	}
	m.Additionals, _, err = parseRRs(raw, off, m.Header.ARCount)
	if err != nil {
		return nil, fmt.Errorf("additionals: %w", err)
	}

	return m, nil
}

func parseRRs(raw []byte, off int, count uint16) ([]RR, int, error) {
	if count == 0 {
		return nil, off, nil
	}
	out := make([]RR, 0, count)
	for i := uint16(0); i < count; i++ {
		name, nextOff, err := readName(raw, off)
		if err != nil {
			return nil, off, err
		}
		off = nextOff
		if off+10 > len(raw) {
			return nil, off, errors.New("truncated RR header")
		}
		rr := RR{
			Name:  name,
			Type:  binary.BigEndian.Uint16(raw[off : off+2]),
			Class: binary.BigEndian.Uint16(raw[off+2 : off+4]),
			TTL:   binary.BigEndian.Uint32(raw[off+4 : off+8]),
		}
		rdLen := int(binary.BigEndian.Uint16(raw[off+8 : off+10]))
		off += 10
		if off+rdLen > len(raw) {
			return nil, off, errors.New("truncated RR rdata")
		}
		rdataStart := off
		rr.RData = append([]byte(nil), raw[off:off+rdLen]...)
		off += rdLen

		// Decode commonly inspected RR types (preserving raw RData for fidelity).
		switch rr.Type {
		case TypeA:
			if rdLen == 4 {
				rr.IP = net.IP(append([]byte(nil), rr.RData...))
			}
		case TypeAAAA:
			if rdLen == 16 {
				rr.IP = net.IP(append([]byte(nil), rr.RData...))
			}
		case TypeCNAME, TypeNS, TypePTR:
			if target, _, derr := readName(raw, rdataStart); derr == nil {
				rr.Target = target
			}
		case TypeMX:
			if rdLen >= 3 {
				rr.Priority = binary.BigEndian.Uint16(raw[rdataStart : rdataStart+2])
				if target, _, derr := readName(raw, rdataStart+2); derr == nil {
					rr.Target = target
				}
			}
		case TypeSOA:
			if mname, next1, err1 := readName(raw, rdataStart); err1 == nil {
				if rname, next2, err2 := readName(raw, next1); err2 == nil && next2+20 <= rdataStart+rdLen {
					rr.Target = mname
					rr.SOARName = rname
					rr.SOATail = append([]byte(nil), raw[next2:next2+20]...)
				}
			}
		case TypeTXT:
			pos := 0
			for pos < len(rr.RData) {
				l := int(rr.RData[pos])
				pos++
				if pos+l > len(rr.RData) {
					break
				}
				rr.TXTs = append(rr.TXTs, string(rr.RData[pos:pos+l]))
				pos += l
			}
		}

		out = append(out, rr)
	}
	return out, off, nil
}

// Pack serializes the DNS Message into RFC-1035 wire bytes.
func (m *Message) Pack() ([]byte, error) {
	buf := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(buf[0:2], m.Header.ID)
	binary.BigEndian.PutUint16(buf[2:4], m.Header.Flags)
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(buf[8:10], uint16(len(m.Authorities)))
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(m.Additionals)))

	var err error
	for _, q := range m.Questions {
		buf, err = appendName(buf, q.Name)
		if err != nil {
			return nil, err
		}
		buf = binary.BigEndian.AppendUint16(buf, q.Type)
		buf = binary.BigEndian.AppendUint16(buf, q.Class)
	}

	for _, section := range [][]RR{m.Answers, m.Authorities, m.Additionals} {
		for _, rr := range section {
			buf, err = appendName(buf, rr.Name)
			if err != nil {
				return nil, err
			}
			buf = binary.BigEndian.AppendUint16(buf, rr.Type)
			buf = binary.BigEndian.AppendUint16(buf, rr.Class)
			buf = binary.BigEndian.AppendUint32(buf, rr.TTL)

			rdata := rr.RData
			// Always re-encode domain-bearing RRs from decoded Target so compressed
			// pointers from a previously parsed packet are never emitted with stale offsets.
			if len(rdata) == 0 ||
				((rr.Type == TypeCNAME || rr.Type == TypeNS || rr.Type == TypePTR || rr.Type == TypeMX) && rr.Target != "") ||
				(rr.Type == TypeSOA && len(rr.SOATail) == 20) {
				rdata, err = encodeRData(rr)
				if err != nil {
					return nil, err
				}
			}
			if len(rdata) > 65535 {
				return nil, errors.New("rdata exceeds 65535 bytes")
			}
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
			buf = append(buf, rdata...)
		}
	}

	return buf, nil
}

func encodeRData(rr RR) ([]byte, error) {
	switch rr.Type {
	case TypeA:
		ip4 := rr.IP.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("invalid IPv4 address for A record: %v", rr.IP)
		}
		return ip4, nil
	case TypeAAAA:
		ip16 := rr.IP.To16()
		if ip16 == nil || rr.IP.To4() != nil {
			return nil, fmt.Errorf("invalid IPv6 address for AAAA record: %v", rr.IP)
		}
		return ip16, nil
	case TypeCNAME, TypeNS, TypePTR:
		return appendName(nil, rr.Target)
	case TypeMX:
		buf := make([]byte, 2, 64)
		binary.BigEndian.PutUint16(buf[0:2], rr.Priority)
		return appendName(buf, rr.Target)
	case TypeSOA:
		if len(rr.SOATail) != 20 {
			return rr.RData, nil
		}
		buf, err := appendName(nil, rr.Target)
		if err != nil {
			return nil, err
		}
		buf, err = appendName(buf, rr.SOARName)
		if err != nil {
			return nil, err
		}
		return append(buf, rr.SOATail...), nil
	case TypeTXT:
		var out []byte
		for _, s := range rr.TXTs {
			for len(s) > 255 {
				out = append(out, 255)
				out = append(out, s[:255]...)
				s = s[255:]
			}
			out = append(out, byte(len(s)))
			out = append(out, s...)
		}
		if len(out) == 0 {
			out = []byte{0}
		}
		return out, nil
	default:
		return rr.RData, nil
	}
}

func readName(raw []byte, start int) (string, int, error) {
	var labels []string
	off := start
	nextAfter := -1
	jumps := 0

	for {
		if off >= len(raw) {
			return "", 0, errors.New("unexpected end of packet while reading name")
		}
		length := int(raw[off])
		if length == 0 {
			off++
			if nextAfter < 0 {
				nextAfter = off
			}
			break
		}
		// Compression pointer (top two bits set: 11xxxxxx)
		if length&0xC0 == 0xC0 {
			if off+1 >= len(raw) {
				return "", 0, errors.New("truncated compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(raw[off:off+2]) & 0x3FFF)
			if ptr >= len(raw) {
				return "", 0, errors.New("compression pointer out of bounds")
			}
			if nextAfter < 0 {
				nextAfter = off + 2
			}
			off = ptr
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("compression pointer loop detected")
			}
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, errors.New("unsupported label type bits")
		}
		off++
		if off+length > len(raw) {
			return "", 0, errors.New("truncated label bytes")
		}
		labels = append(labels, strings.ToLower(string(raw[off:off+length])))
		off += length
		if len(labels) > 128 {
			return "", 0, errors.New("domain name exceeds maximum label count")
		}
	}

	return strings.Join(labels, "."), nextAfter, nil
}

func appendName(buf []byte, name string) ([]byte, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if clean == "" {
		return append(buf, 0), nil
	}
	parts := strings.Split(clean, ".")
	totalLen := 1
	for _, label := range parts {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", label, name)
		}
		totalLen += len(label) + 1
		if totalLen > 255 {
			return nil, fmt.Errorf("DNS name exceeds 255 bytes: %q", name)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0), nil
}

// NewQuery creates a standard recursive DNS query message.
func NewQuery(id uint16, name string, qtype uint16) *Message {
	return &Message{
		Header: Header{
			ID:      id,
			Flags:   FlagRD,
			QDCount: 1,
		},
		Questions: []Question{
			{Name: NormalizeDomain(name), Type: qtype, Class: ClassIN},
		},
	}
}

// NewResponse creates a DNS response skeleton matching the incoming request.
func NewResponse(req *Message, rcode uint16) *Message {
	flags := FlagQR | FlagRA | (rcode & 0x000F)
	if req.Header.Flags&FlagRD != 0 {
		flags |= FlagRD
	}
	qs := append([]Question(nil), req.Questions...)
	return &Message{
		Header: Header{
			ID:      req.Header.ID,
			Flags:   flags,
			QDCount: uint16(len(qs)),
		},
		Questions: qs,
	}
}

// AddA appends an IPv4 A answer record.
func (m *Message) AddA(name string, ttl uint32, ip net.IP) {
	ip4 := ip.To4()
	if ip4 == nil {
		return
	}
	m.Answers = append(m.Answers, RR{
		Name:  NormalizeDomain(name),
		Type:  TypeA,
		Class: ClassIN,
		TTL:   ttl,
		IP:    ip4,
		RData: append([]byte(nil), ip4...),
	})
}

// AddAAAA appends an IPv6 AAAA answer record.
func (m *Message) AddAAAA(name string, ttl uint32, ip net.IP) {
	ip16 := ip.To16()
	if ip16 == nil || ip.To4() != nil {
		return
	}
	m.Answers = append(m.Answers, RR{
		Name:  NormalizeDomain(name),
		Type:  TypeAAAA,
		Class: ClassIN,
		TTL:   ttl,
		IP:    ip16,
		RData: append([]byte(nil), ip16...),
	})
}

// AddCNAME appends a CNAME answer record.
func (m *Message) AddCNAME(name string, ttl uint32, target string) {
	normTarget := NormalizeDomain(target)
	rdata, _ := appendName(nil, normTarget)
	m.Answers = append(m.Answers, RR{
		Name:   NormalizeDomain(name),
		Type:   TypeCNAME,
		Class:  ClassIN,
		TTL:    ttl,
		Target: normTarget,
		RData:  rdata,
	})
}

// AddTXT appends a TXT answer record.
func (m *Message) AddTXT(name string, ttl uint32, text string) {
	rr := RR{
		Name:  NormalizeDomain(name),
		Type:  TypeTXT,
		Class: ClassIN,
		TTL:   ttl,
		TXTs:  []string{text},
	}
	rr.RData, _ = encodeRData(rr)
	m.Answers = append(m.Answers, rr)
}

// ExtractCNAMEs returns all CNAME target domains present in the Answer section.
func (m *Message) ExtractCNAMEs() []string {
	var out []string
	for _, a := range m.Answers {
		if a.Type == TypeCNAME && a.Target != "" {
			out = append(out, NormalizeDomain(a.Target))
		}
	}
	return out
}

// ExtractIPs returns all IPv4 and IPv6 addresses present in the Answer section.
func (m *Message) ExtractIPs() []net.IP {
	var out []net.IP
	for _, a := range m.Answers {
		if (a.Type == TypeA || a.Type == TypeAAAA) && a.IP != nil {
			out = append(out, a.IP)
		}
	}
	return out
}

// AnswerSummary returns human-readable string representations of answers.
func (m *Message) AnswerSummary() []string {
	out := make([]string, 0, len(m.Answers))
	for _, a := range m.Answers {
		switch a.Type {
		case TypeA, TypeAAAA:
			if a.IP != nil {
				out = append(out, a.IP.String())
			}
		case TypeCNAME, TypeNS, TypePTR:
			if a.Target != "" {
				out = append(out, a.Target)
			}
		case TypeMX:
			out = append(out, fmt.Sprintf("%d %s", a.Priority, a.Target))
		case TypeTXT:
			out = append(out, strings.Join(a.TXTs, " "))
		default:
			out = append(out, fmt.Sprintf("%s(%dB)", TypeName(a.Type), len(a.RData)))
		}
	}
	return out
}

// MinTTL computes the lowest TTL across answer/authority records, falling back to fallbackTTL.
func (m *Message) MinTTL(fallbackTTL uint32) uint32 {
	found := false
	min := uint32(0)
	for _, rr := range m.Answers {
		if !found || rr.TTL < min {
			min = rr.TTL
			found = true
		}
	}
	if !found {
		for _, rr := range m.Authorities {
			if rr.Type == TypeSOA {
				if !found || rr.TTL < min {
					min = rr.TTL
					found = true
				}
			}
		}
	}
	if !found {
		return fallbackTTL
	}
	return min
}

// RewriteID returns a copy of raw DNS wire bytes with the 2-byte Transaction ID replaced.
func RewriteID(raw []byte, id uint16) []byte {
	if len(raw) < 2 {
		return nil
	}
	cp := append([]byte(nil), raw...)
	binary.BigEndian.PutUint16(cp[0:2], id)
	return cp
}

// NormalizeDomain lowercases and trims trailing dots and whitespace.
func NormalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// TypeName returns the standard DNS mnemonic for a QType.
func TypeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeOPT:
		return "OPT"
	case TypeHTTPS:
		return "HTTPS"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// ParseType converts a DNS record type name into its numeric QType.
func ParseType(s string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "A", "":
		return TypeA
	case "AAAA":
		return TypeAAAA
	case "CNAME":
		return TypeCNAME
	case "TXT":
		return TypeTXT
	case "MX":
		return TypeMX
	case "NS":
		return TypeNS
	case "PTR":
		return TypePTR
	case "SOA":
		return TypeSOA
	case "SRV":
		return TypeSRV
	case "HTTPS":
		return TypeHTTPS
	case "ANY":
		return TypeANY
	default:
		return TypeA
	}
}

// RCodeName returns the human-readable mnemonic for a DNS RCode.
func RCodeName(rc uint16) string {
	switch rc {
	case RCodeNoError:
		return "NOERROR"
	case RCodeFormErr:
		return "FORMERR"
	case RCodeServFail:
		return "SERVFAIL"
	case RCodeNXDomain:
		return "NXDOMAIN"
	case RCodeNotImp:
		return "NOTIMP"
	case RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rc)
	}
}
