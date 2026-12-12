package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIInitCheckTestBench(t *testing.T) {
	dir := t.TempDir()
	proj := filepath.Join(dir, "shield")

	var out, errBuf bytes.Buffer
	if code := Run([]string{"init", proj}, &out, &errBuf); code != 0 {
		t.Fatalf("init failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	origWD, _ := os.Getwd()
	defer func() { _ = os.Chdir(origWD) }()
	if err := os.Chdir(proj); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"check"}, &out, &errBuf); code != 0 {
		t.Fatalf("check failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Configuration OK") {
		t.Fatalf("unexpected check output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"test", "ads.example.com"}, &out, &errBuf); code != 0 {
		t.Fatalf("test failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Status:   blocked") {
		t.Fatalf("expected ads.example.com blocked from custom-blocklist.txt, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"bench", "--iterations", "5000"}, &out, &errBuf); code != 0 {
		t.Fatalf("bench failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Filter Lookups:") {
		t.Fatalf("unexpected bench output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"nope"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unknown command, got %d", code)
	}
}
