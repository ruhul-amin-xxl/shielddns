package security

import (
	"net"
	"strings"

	"github.com/ruhul-amin-xxl/shielddns/internal/dnsmsg"
)

// IsPrivateOrLocalIP reports whether ip belongs to loopback, RFC-1918 private,
// link-local, unique-local IPv6, or unspecified ranges targeted by DNS rebinding attacks.
func IsPrivateOrLocalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	// CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

// CheckRebinding returns the first disallowed private IP if domain is not exempt
// and the upstream response resolved to a private/local IP address.
func CheckRebinding(domain string, ips []net.IP, exemptPatterns []string) (net.IP, bool) {
	if len(ips) == 0 {
		return nil, false
	}
	dom := dnsmsg.NormalizeDomain(domain)
	if isExemptDomain(dom, exemptPatterns) {
		return nil, false
	}
	for _, ip := range ips {
		if IsPrivateOrLocalIP(ip) {
			return ip, true
		}
	}
	return nil, false
}

func isExemptDomain(dom string, patterns []string) bool {
	for _, raw := range patterns {
		pat := dnsmsg.NormalizeDomain(raw)
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := strings.TrimPrefix(pat, "*.")
			if dom == suffix || strings.HasSuffix(dom, "."+suffix) {
				return true
			}
		} else if dom == pat {
			return true
		}
	}
	return false
}
