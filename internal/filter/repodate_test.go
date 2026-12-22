package filter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestGithubFile(t *testing.T) {
	defer func(a string) { githubAPI = a }(githubAPI)
	githubAPI = "https://api.test"
	for src, want := range map[string]string{
		"https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV.txt":           "https://api.test/repos/Perflyst/PiHoleBlocklist/commits?path=SmartTV.txt&per_page=1&sha=master",
		"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.samsung.txt": "https://api.test/repos/hagezi/dns-blocklists/commits?path=adblock%2Fnative.samsung.txt&per_page=1&sha=main",
		"https://raw.githubusercontent.com/o/r/refs/heads/dev/a/b.txt":                            "https://api.test/repos/o/r/commits?path=a%2Fb.txt&per_page=1&sha=dev",
		"https://raw.githubusercontent.com/o/r/main":                                              "",
		"https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt":                      "",
	} {
		got, ok := githubFile(src)
		if ok != (want != "") || got != want {
			t.Errorf("%s: got %q %v, want %q", src, got, ok, want)
		}
	}
}

// A list whose header date is years old but whose file changed recently
// on GitHub shows the recent date, looked up once per version.
func TestRepoDate(t *testing.T) {
	var calls atomic.Int32
	fail := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "rate limited", http.StatusForbidden)
			return
		}
		if r.URL.Path != "/repos/o/r/commits" || r.URL.Query().Get("path") != "tv.txt" {
			t.Errorf("unexpected lookup %s", r.URL)
		}
		_, _ = w.Write([]byte(`[{"commit":{"committer":{"date":"2026-09-08T10:00:00Z"}}}]`))
	}))
	defer srv.Close()
	defer func(a string) { githubAPI = a }(githubAPI)
	githubAPI = srv.URL

	e := &Engine{client: srv.Client()}
	path := filepath.Join(t.TempDir(), "list.txt")
	src := "https://raw.githubusercontent.com/o/r/master/tv.txt"
	save := func(s string) {
		old, _ := fileSHA(path)
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		noteCopy(path, old, time.Time{})
		e.noteRepoDate(context.Background(), src, path)
	}
	save("# Version: 13July2023v1\ntv.example\n")
	got, from := listChanged(path)
	if from != "repo" || !got.Equal(time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("got %v from %q, want 2026-09-08 from repo", got, from)
	}
	save("# Version: 13July2023v1\ntv.example\n") // same contents: no lookup
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
	fail.Store(true)
	save("# Version: 13July2023v1\ntv.example\nmore.example\n")  // new version, lookup fails
	save("# Version: 13July2023v1\ntv.example\nmore2.example\n") // failed recently: no retry
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d lookups, want 2", n)
	}
	if _, from := listChanged(path); from != "seen" {
		t.Fatalf("after a failed lookup the date comes from %q, want seen", from)
	}
}
