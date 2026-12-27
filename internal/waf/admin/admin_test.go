package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
	"github.com/jahrulnr/go-waf/internal/waf/learn"
)

const token = "0123456789abcdef-token"

func newStore(t *testing.T) (*learn.Store, string) {
	t.Helper()
	s, err := learn.Open(learn.Config{Mode: learn.Suggest, File: filepath.Join(t.TempDir(), "learn.json")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	k := learn.Key{Path: "/search", Zone: detect.ZoneQuery, Name: "q\x1b[2J"}
	s.Observe(learn.Event{Source: 1, Blocked: true, Fields: []learn.Seen{{Key: k, Score: 5, Mask: "<script>", Hits: []detect.Hit{{Rule: "tag", Group: detect.XSS, Points: 5}}}}})
	for s.Stats().Requests == 0 { // until the learner has seen it
	}
	return s, k.ID()
}

func get(h http.Handler, method, path, auth string) (int, map[string]any) {
	r := httptest.NewRequest(method, path, nil)
	if auth != "" {
		r.Header.Set("Authorization", "Bearer "+auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v
}

func TestAPI(t *testing.T) {
	store, id := newStore(t)
	h := Handler(Info{Mode: "block"}, store, &Events{}, token)
	for _, auth := range []string{"", "wrong", token + "x"} {
		for _, c := range [][2]string{{"GET", "/api/status"}, {"GET", "/api/findings"}, {"GET", "/api/events"}, {"POST", "/api/findings/" + id + "/approve"}} {
			if code, v := get(h, c[0], c[1], auth); code != 401 || v["learn"] != nil || v["items"] != nil {
				t.Errorf("%s %s with token %q: %d %v", c[0], c[1], auth, code, v)
			}
		}
	}
	if n := store.Stats().Excused; n != 0 {
		t.Fatalf("%d exceptions without the token", n)
	}
	for _, c := range []struct {
		method, path string
		code         int
	}{
		{"GET", "/api/status", 200}, {"GET", "/api/findings?state=pending", 200}, {"GET", "/api/findings/" + id + "/approve", 405},
		{"POST", "/api/findings/nope/approve", 404}, {"POST", "/api/findings/" + id + "/delete", 400}, {"POST", "/api/findings/" + id + "/approve", 200}, {"GET", "/x", 404},
	} {
		if code, v := get(h, c.method, c.path, token); code != c.code {
			t.Errorf("%s %s: %d %v, want %d", c.method, c.path, code, v, c.code)
		}
	}
	if _, v := get(h, "GET", "/api/findings?state=approved&limit=1", token); v["total"] != 1.0 {
		t.Errorf("approved: %v", v)
	}
	if code, v := get(Handler(Info{}, nil, &Events{}, ""), "POST", "/api/findings/x/approve", ""); code != 409 {
		t.Errorf("learning off: %d %v", code, v)
	}
}

func TestPageIsLockedDown(t *testing.T) {
	w := httptest.NewRecorder()
	Handler(Info{}, nil, &Events{}, token).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	csp := w.Header().Get("Content-Security-Policy")
	if w.Code != 200 || strings.Count(csp, "'sha256-") != 2 || strings.Contains(csp, "unsafe") || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	for _, bad := range []string{"innerHTML", "style=", "onclick=", "http://", "https://"} {
		if strings.Contains(string(page), bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
}

func TestEventsKeepTheNewest(t *testing.T) {
	var e Events
	for i := range 450 {
		e.Add(Event{Score: i})
	}
	if l := e.List(); len(l) != 200 || l[0].Score != 449 || l[199].Score != 250 {
		t.Errorf("%d events, from %d to %d", len(l), l[0].Score, l[len(l)-1].Score)
	}
}

func TestListeners(t *testing.T) {
	for _, short := range []string{"", "short"} {
		if _, err := ListenTCP("127.0.0.1:0", short); err != ErrNoToken {
			t.Errorf("token %q: %v", short, err)
		}
	}
	name := filepath.Join(t.TempDir(), "data", "waf.sock")
	os.MkdirAll(filepath.Dir(name), 0o700)
	os.WriteFile(name, nil, 0o600) // left over
	l, err := ListenSocket(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if info, err := os.Stat(name); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info, err)
	}
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.Close()
		}
	}()
	if _, err := ListenSocket(name); err == nil {
		t.Error("two programs share the socket")
	}
}

func TestCLI(t *testing.T) {
	store, id := newStore(t)
	events := &Events{}
	events.Add(Event{Method: "GET", Path: "/a\x1b[2J", Field: "query:q"})
	dir, _ := os.MkdirTemp("", "waf") // t.TempDir() can be too long for a socket
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "s")
	l, err := ListenSocket(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go Serve(l, Handler(Info{Mode: "block", Engine: "score", Threshold: 5}, store, events, ""))
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		return CLI(name, args, &out, &errOut), out.String(), errOut.String()
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 0, "usage"}, {[]string{"status"}, 0, "stops at 5 points"}, {[]string{"list"}, 0, id}, {[]string{"events"}, 0, `/a\x1b`},
		{[]string{"approve", id}, 0, "approved"}, {[]string{"list"}, 0, "nothing"}, {[]string{"list", "approved"}, 0, id},
		{[]string{"reject", id}, 0, "rejected"}, {[]string{"reset", id}, 0, "forgotten"},
		{[]string{"reset", id}, 1, "no finding"}, {[]string{"approve"}, 2, "usage"}, {[]string{"x"}, 2, "usage"},
	} {
		code, out, errOut := run(c.args...)
		if code != c.code || !strings.Contains(out+errOut, c.want) {
			t.Errorf("%v: %d %s%s, want %d with %q", c.args, code, out, errOut, c.code, c.want)
		}
		if strings.Contains(out, "\x1b") {
			t.Errorf("%v lets a visitor control the terminal", c.args)
		}
	}
	if _, out, _ := run("status", "--json"); !json.Valid([]byte(out)) {
		t.Errorf("not JSON: %s", out)
	}
	if code := CLI(name+"x", []string{"status"}, io.Discard, io.Discard); code != 1 {
		t.Errorf("no go-waf: exit code %d", code)
	}
}
