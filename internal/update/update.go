// Package update checks GitHub Releases for a newer ShieldDNS version.
package update

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const releasesAPI = "https://api.github.com/repos/ruhul-amin-xxl/shielddns/releases/latest"

// Info describes the latest release.
type Info struct {
	Tag     string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
	Name    string `json:"name"`
}

// Latest fetches the newest release info.
func Latest() (*Info, error) {
	req, err := http.NewRequest(http.MethodGet, releasesAPI, nil)
	if err != nil { return nil, err }
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "shielddns-update-check")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil { return nil, err }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("github releases: %s", resp.Status)
	}
	var info Info
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil { return nil, err }
	return &info, nil
}

// IsNewer reports whether tag (e.g. v2.0.0) is newer than current (2.0.0).
func IsNewer(tag, current string) bool {
	t := parse(tag); c := parse(current)
	for i := 0; i < 3; i++ {
		if t[i] != c[i] { return t[i] > c[i] }
	}
	return false
}

func parse(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 { v = v[:i] }
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		out[i], _ = strconv.Atoi(parts[i])
	}
	return out
}

// Check prints a notice to w if a newer release exists. Best-effort.
func Check(current string, w io.Writer) {
	info, err := Latest()
	if err != nil || info == nil { return }
	if IsNewer(info.Tag, current) {
		fmt.Fprintf(w, "\n⬆ ShieldDNS %s is available (you have %s): %s\n  Run 'shielddns update' for download links.\n", info.Tag, current, info.HTMLURL)
	}
}
