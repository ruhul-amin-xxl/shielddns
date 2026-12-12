package security

import (
	"fmt"
	"math"
	"strings"

	"github.com/ruhul-amin-xxl/shielddns/internal/config"
	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

// ThreatReport describes heuristic anomaly findings for a queried domain.
type ThreatReport struct {
	Suspicious bool    `json:"suspicious"`
	Category   string  `json:"category,omitempty"` // "dns-tunneling" | "dga"
	Score      int     `json:"score"`              // 0..100
	Entropy    float64 `json:"entropy"`
	Reason     string  `json:"reason,omitempty"`
}

var benignThreatSuffixes = []string{
	"in-addr.arpa",
	"ip6.arpa",
	"arpa",
	"local",
	"home.lab",
	"cloudfront.net",
	"amazonaws.com",
	"akamaiedge.net",
	"akamaized.net",
	"fastly.net",
	"googleusercontent.com",
	"googleapis.com",
	"gstatic.com",
	"github.io",
	"githubusercontent.com",
	"azureedge.net",
	"cloudflare.net",
}

// AnalyzeDomain inspects a queried domain for DNS tunneling and DGA malware signatures
// using zero-dependency information-theoretic heuristics.
func AnalyzeDomain(domain string, cfg config.SecurityConfig) ThreatReport {
	if cfg.ThreatDetector == "off" {
		return ThreatReport{}
	}
	dom := dnsmsg.NormalizeDomain(domain)
	if dom == "" || !strings.Contains(dom, ".") {
		return ThreatReport{}
	}

	// Skip well-known reverse DNS, SRV/DMARC prefixes, and CDN hash domains.
	for _, suf := range benignThreatSuffixes {
		if dom == suf || strings.HasSuffix(dom, "."+suf) {
			return ThreatReport{}
		}
	}
	if strings.HasPrefix(dom, "_") || strings.Contains(dom, "._") {
		return ThreatReport{}
	}

	labels := strings.Split(dom, ".")
	depth := len(labels)

	maxLabelLen := 0
	longestLabel := ""
	for _, l := range labels[:len(labels)-1] {
		if len(l) > maxLabelLen {
			maxLabelLen = len(l)
			longestLabel = l
		}
	}

	// 1. Subdomain payload inspection (DNS Tunneling: deep chains or long encoded labels)
	subPayload := ""
	if len(labels) > 2 {
		subPayload = strings.Join(labels[:len(labels)-2], "")
	}
	subEntropy := ShannonEntropy(subPayload)
	longestEntropy := ShannonEntropy(longestLabel)

	if depth > cfg.MaxSubdomainDepth {
		return ThreatReport{
			Suspicious: true,
			Category:   "dns-tunneling",
			Score:      90,
			Entropy:    round2(subEntropy),
			Reason:     fmt.Sprintf("excessive subdomain depth (%d labels > %d)", depth, cfg.MaxSubdomainDepth),
		}
	}

	if maxLabelLen >= cfg.MaxLabelLength && longestEntropy >= 3.4 {
		return ThreatReport{
			Suspicious: true,
			Category:   "dns-tunneling",
			Score:      92,
			Entropy:    round2(longestEntropy),
			Reason:     fmt.Sprintf("suspiciously long high-entropy label (%d chars, H=%.2f)", maxLabelLen, longestEntropy),
		}
	}

	if len(subPayload) >= 24 && subEntropy >= cfg.EntropyThreshold {
		return ThreatReport{
			Suspicious: true,
			Category:   "dns-tunneling",
			Score:      88,
			Entropy:    round2(subEntropy),
			Reason:     fmt.Sprintf("high-entropy subdomain payload (len=%d, H=%.2f >= %.2f)", len(subPayload), subEntropy, cfg.EntropyThreshold),
		}
	}

	// 2. DGA (Domain Generation Algorithm) check on second-level domain (SLD)
	if len(labels) >= 2 {
		sld := labels[len(labels)-2]
		if len(sld) >= 14 {
			sldEntropy := ShannonEntropy(sld)
			vowelRatio, digitRatio := charRatios(sld)
			if sldEntropy >= 3.7 && (vowelRatio < 0.14 || digitRatio > 0.35) {
				return ThreatReport{
					Suspicious: true,
					Category:   "dga",
					Score:      85,
					Entropy:    round2(sldEntropy),
					Reason:     fmt.Sprintf("DGA-like domain %q (H=%.2f, vowels=%.0f%%, digits=%.0f%%)", sld, sldEntropy, vowelRatio*100, digitRatio*100),
				}
			}
		}
	}

	return ThreatReport{
		Suspicious: false,
		Entropy:    round2(math.Max(subEntropy, longestEntropy)),
	}
}

// ShannonEntropy calculates the Shannon entropy (in bits per character) of s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func charRatios(s string) (vowelRatio, digitRatio float64) {
	if len(s) == 0 {
		return 0, 0
	}
	vowels := 0
	digits := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case 'a', 'e', 'i', 'o', 'u':
			vowels++
		default:
			if ch >= '0' && ch <= '9' {
				digits++
			}
		}
	}
	n := float64(len(s))
	return float64(vowels) / n, float64(digits) / n
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
