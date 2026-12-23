//go:build !windows

package sysdns

type nonWindowsOps struct{}

func defaultPlatformOps() platformOps {
	return nonWindowsOps{}
}

func (nonWindowsOps) supported() bool { return false }
func (nonWindowsOps) isAdmin() bool   { return false }
func (nonWindowsOps) detectActiveAdapter() (adapterSnapshot, error) {
	return adapterSnapshot{}, ErrUnsupportedPlatform
}
func (nonWindowsOps) setAdapterDNS(string, string) error {
	return ErrUnsupportedPlatform
}
func (nonWindowsOps) restoreAdapterDNS(adapterSnapshot) error {
	return nil
}
