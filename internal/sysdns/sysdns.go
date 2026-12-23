package sysdns

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
)

// ErrAdminRequired is returned when attempting to modify Windows adapter DNS without Administrator privileges.
var ErrAdminRequired = errors.New("administrator privileges are required to modify Windows network adapter DNS settings")

// ErrPort53Required is returned when ShieldDNS is not listening on UDP port 53, which Windows requires for system DNS.
var ErrPort53Required = errors.New("Windows system DNS only queries port 53; start ShieldDNS with --dns 127.0.0.1:53 (or 0.0.0.0:53) as Administrator")

// ErrUnsupportedPlatform is returned on non-Windows platforms.
var ErrUnsupportedPlatform = errors.New("automatic Windows adapter DNS configuration is only supported on Windows")

type adapterSnapshot struct {
	Name    string
	IsDHCP  bool
	Servers []string
}

type platformOps interface {
	supported() bool
	isAdmin() bool
	detectActiveAdapter() (adapterSnapshot, error)
	setAdapterDNS(adapter string, primary string) error
	restoreAdapterDNS(snap adapterSnapshot) error
}

// Status describes the current Windows system DNS integration state for the dashboard and CLI.
type Status struct {
	Supported    bool     `json:"supported"`
	Platform     string   `json:"platform"`
	IsAdmin      bool     `json:"isAdmin"`
	Active       bool     `json:"active"`
	AdapterName  string   `json:"adapterName,omitempty"`
	AppliedDNS   string   `json:"appliedDns,omitempty"`
	PreviousDHCP bool     `json:"previousDhcp"`
	PreviousDNS  []string `json:"previousDns,omitempty"`
	ListenAddr   string   `json:"listenAddr"`
	Port53Ready  bool     `json:"port53Ready"`
	Message      string   `json:"message"`
	LastError    string   `json:"lastError,omitempty"`
}

// Manager coordinates safe set/restore of the active Windows network adapter DNS with restore-on-exit.
type Manager struct {
	mu         sync.Mutex
	listenAddr string
	ops        platformOps
	active     bool
	appliedDNS string
	saved      adapterSnapshot
	lastErr    string
}

// NewManager creates a system DNS Manager bound to the active ShieldDNS DNSListen address.
func NewManager(dnsListenAddr string) *Manager {
	return &Manager{
		listenAddr: dnsListenAddr,
		ops:        defaultPlatformOps(),
	}
}

// UpdateListenAddr updates the tracked DNS listen address.
func (m *Manager) UpdateListenAddr(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listenAddr = addr
}

// ParseTargetDNS validates that listenAddr is on port 53 and returns the local IP to assign to Windows DNS.
func ParseTargetDNS(listenAddr string) (string, bool) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port != "53" {
		return "", false
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "127.0.0.1", true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			return ip.String(), true
		}
		return "127.0.0.1", true
	}
	return "127.0.0.1", true
}

// Status returns the current system DNS state without mutating OS settings.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() Status {
	_, port53 := ParseTargetDNS(m.listenAddr)
	isAdm := m.ops.isAdmin()
	sup := m.ops.supported()

	st := Status{
		Supported:    sup,
		Platform:     runtime.GOOS,
		IsAdmin:      isAdm,
		Active:       m.active,
		AdapterName:  m.saved.Name,
		AppliedDNS:   m.appliedDNS,
		PreviousDHCP: m.saved.IsDHCP,
		PreviousDNS:  append([]string(nil), m.saved.Servers...),
		ListenAddr:   m.listenAddr,
		Port53Ready:  port53,
		LastError:    m.lastErr,
	}

	switch {
	case !sup:
		st.Message = fmt.Sprintf("Running on %s — automatic Windows adapter DNS switching is enabled on Windows builds.", runtime.GOOS)
	case m.active:
		st.Message = fmt.Sprintf("Windows adapter %q is routed through ShieldDNS (%s) and will restore automatically on exit.", m.saved.Name, m.appliedDNS)
	case !isAdm:
		st.Message = "Run ShieldDNS as Administrator to enable one-click Windows adapter DNS management."
	case !port53:
		st.Message = fmt.Sprintf("Listening on %s — restart with --dns 127.0.0.1:53 (as Administrator) to set as Windows system DNS.", m.listenAddr)
	default:
		st.Message = "Ready to route active Windows network adapter DNS to ShieldDNS (127.0.0.1)."
	}
	return st
}

// Apply sets the active Windows network adapter's IPv4 DNS to ShieldDNS and snapshots prior settings for Restore.
func (m *Manager) Apply() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.ops.supported() {
		m.lastErr = ErrUnsupportedPlatform.Error()
		return m.statusLocked(), ErrUnsupportedPlatform
	}
	if !m.ops.isAdmin() {
		m.lastErr = ErrAdminRequired.Error()
		return m.statusLocked(), ErrAdminRequired
	}
	targetIP, ok := ParseTargetDNS(m.listenAddr)
	if !ok {
		m.lastErr = ErrPort53Required.Error()
		return m.statusLocked(), ErrPort53Required
	}
	if m.active {
		m.lastErr = ""
		return m.statusLocked(), nil
	}

	snap, err := m.ops.detectActiveAdapter()
	if err != nil {
		m.lastErr = err.Error()
		return m.statusLocked(), err
	}
	if err := m.ops.setAdapterDNS(snap.Name, targetIP); err != nil {
		m.lastErr = err.Error()
		return m.statusLocked(), err
	}

	m.saved = snap
	m.appliedDNS = targetIP
	m.active = true
	m.lastErr = ""
	return m.statusLocked(), nil
}

// Restore reverts the Windows network adapter to its original DHCP or static DNS configuration.
// Calling Restore when inactive is a safe no-op.
func (m *Manager) Restore() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.active {
		return m.statusLocked(), nil
	}
	if err := m.ops.restoreAdapterDNS(m.saved); err != nil {
		m.lastErr = err.Error()
		return m.statusLocked(), err
	}
	m.active = false
	m.appliedDNS = ""
	m.lastErr = ""
	return m.statusLocked(), nil
}
