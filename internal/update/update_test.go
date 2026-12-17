package update

import "testing"

func TestIsNewer(t *testing.T) {
	cases := []struct{ tag, cur string; want bool }{
		{"v2.0.0", "1.9.9", true}, {"v2.0.0", "2.0.0", false},
		{"v1.0.1", "1.0.0", true}, {"v0.9.0", "1.0.0", false},
		{"v2.1.0-beta", "2.0.0", true},
	}
	for _, c := range cases {
		if got := IsNewer(c.tag, c.cur); got != c.want {
			t.Errorf("IsNewer(%q,%q)=%v want %v", c.tag, c.cur, got, c.want)
		}
	}
}
