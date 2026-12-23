//go:build windows

package sysdns

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

type windowsOps struct{}

func defaultPlatformOps() platformOps {
	return windowsOps{}
}

func (windowsOps) supported() bool { return true }

func (windowsOps) isAdmin() bool {
	shell32 := syscall.NewLazyDLL("shell32.dll")
	proc := shell32.NewProc("IsUserAnAdmin")
	r1, _, _ := proc.Call()
	return r1 != 0
}

type psAdapterDNS struct {
	Name    string   `json:"Name"`
	IsDHCP  bool     `json:"IsDHCP"`
	Servers []string `json:"Servers"`
}

func (windowsOps) detectActiveAdapter() (adapterSnapshot, error) {
	script := `$ErrorActionPreference = 'Stop'
$adapter = Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | Sort-Object LinkSpeed -Descending | Select-Object -First 1
if (-not $adapter) {
  $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' } | Select-Object -First 1
}
if (-not $adapter) { throw 'No active connected network adapter found.' }
$dns = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4
$ifip = Get-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4
$isDhcp = ($ifip.Dhcp -eq 'Enabled') -and ($dns.ServerAddresses.Count -eq 0)
[pscustomobject]@{
  Name = $adapter.Name
  IsDHCP = [bool]$isDhcp
  Servers = @($dns.ServerAddresses)
} | ConvertTo-Json -Compress`

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return adapterSnapshot{}, fmt.Errorf("detect active Windows adapter: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var parsed psAdapterDNS
	if err := json.Unmarshal(out, &parsed); err != nil {
		return adapterSnapshot{}, fmt.Errorf("parse Windows adapter DNS JSON: %w", err)
	}
	if strings.TrimSpace(parsed.Name) == "" {
		return adapterSnapshot{}, errors.New("active Windows adapter returned an empty interface name")
	}
	return adapterSnapshot{
		Name:    parsed.Name,
		IsDHCP:  parsed.IsDHCP,
		Servers: parsed.Servers,
	}, nil
}

func (windowsOps) setAdapterDNS(adapter string, primary string) error {
	cmd := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
		fmt.Sprintf("name=%s", adapter), "source=static", fmt.Sprintf("address=%s", primary), "validate=no")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set dnsservers on %q: %w (%s)", adapter, err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("ipconfig", "/flushdns").Run()
	return nil
}

func (windowsOps) restoreAdapterDNS(snap adapterSnapshot) error {
	if strings.TrimSpace(snap.Name) == "" {
		return nil
	}
	if snap.IsDHCP || len(snap.Servers) == 0 {
		cmd := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
			fmt.Sprintf("name=%s", snap.Name), "source=dhcp")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("netsh restore DHCP DNS on %q: %w (%s)", snap.Name, err, strings.TrimSpace(string(out)))
		}
		_ = exec.Command("ipconfig", "/flushdns").Run()
		return nil
	}

	cmd := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
		fmt.Sprintf("name=%s", snap.Name), "source=static", fmt.Sprintf("address=%s", snap.Servers[0]), "validate=no")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh restore primary DNS on %q: %w (%s)", snap.Name, err, strings.TrimSpace(string(out)))
	}
	for i := 1; i < len(snap.Servers); i++ {
		_ = exec.Command("netsh", "interface", "ipv4", "add", "dnsservers",
			fmt.Sprintf("name=%s", snap.Name), fmt.Sprintf("address=%s", snap.Servers[i]),
			fmt.Sprintf("index=%d", i+1), "validate=no").Run()
	}
	_ = exec.Command("ipconfig", "/flushdns").Run()
	return nil
}
