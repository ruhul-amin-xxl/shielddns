package sysdns

import (
	"errors"
	"testing"
)

type mockOps struct {
	sup         bool
	adm         bool
	snap        adapterSnapshot
	setCalled   string
	restored    bool
	restoreSnap adapterSnapshot
}

func (m *mockOps) supported() bool { return m.sup }
func (m *mockOps) isAdmin() bool   { return m.adm }
func (m *mockOps) detectActiveAdapter() (adapterSnapshot, error) {
	return m.snap, nil
}
func (m *mockOps) setAdapterDNS(_ string, primary string) error {
	m.setCalled = primary
	return nil
}
func (m *mockOps) restoreAdapterDNS(snap adapterSnapshot) error {
	m.restored = true
	m.restoreSnap = snap
	return nil
}

func TestManagerAdminGuardPort53AndRestoreLifecycle(t *testing.T) {
	ops := &mockOps{
		sup:  true,
		adm:  false,
		snap: adapterSnapshot{Name: "Wi-Fi", IsDHCP: false, Servers: []string{"1.1.1.1", "8.8.8.8"}},
	}
	mgr := &Manager{listenAddr: "127.0.0.1:5353", ops: ops}

	// 1. Rejects non-admin
	if _, err := mgr.Apply(); !errors.Is(err, ErrAdminRequired) {
		t.Fatalf("expected ErrAdminRequired, got %v", err)
	}

	// 2. Rejects non-53 DNS port
	ops.adm = true
	if _, err := mgr.Apply(); !errors.Is(err, ErrPort53Required) {
		t.Fatalf("expected ErrPort53Required on port 5353, got %v", err)
	}

	// 3. Succeeds when Admin + port 53 and snapshots previous adapter DNS
	mgr.UpdateListenAddr("0.0.0.0:53")
	st, err := mgr.Apply()
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !st.Active || st.AppliedDNS != "127.0.0.1" || st.AdapterName != "Wi-Fi" || ops.setCalled != "127.0.0.1" {
		t.Fatalf("unexpected active status: %+v", st)
	}

	// 4. Restore reverts saved snapshot cleanly and is idempotent
	stRestored, err := mgr.Restore()
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if stRestored.Active || !ops.restored || len(ops.restoreSnap.Servers) != 2 {
		t.Fatalf("expected clean restore, got status=%+v ops=%+v", stRestored, ops)
	}
}
