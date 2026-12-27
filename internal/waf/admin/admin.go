// Package admin shows what the WAF stopped and learned, and lets the admin
// approve, reject or undo exceptions. The same HTTP API serves the dashboard,
// the "go-waf waf" command and scripts.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jahrulnr/go-waf/internal/waf/learn"
)

//go:embed ui.html
var page []byte

// Info is what the WAF is set to do.
type Info struct {
	Engine    string `json:"engine"`
	Mode      string `json:"mode"`
	Threshold int    `json:"threshold"`
	Headers   bool   `json:"headers"`
	Body      bool   `json:"body"`
}

// Event is one request that was stopped, or would have been.
type Event struct {
	Time    int64    `json:"time"`
	Ref     string   `json:"ref"`
	IP      string   `json:"ip"`
	Method  string   `json:"method"`
	Path    string   `json:"path"`
	Field   string   `json:"field"`
	Rules   []string `json:"rules"`
	Score   int      `json:"score"`
	Value   string   `json:"value"`
	Blocked bool     `json:"blocked"`
}

// Events keeps the last requests in memory. They are never written to disk.
type Events struct {
	mu   sync.Mutex
	ring [200]Event
	n    int
}

// Add remembers an event.
func (e *Events) Add(x Event) {
	e.mu.Lock()
	e.ring[e.n%len(e.ring)] = x
	e.n++
	e.mu.Unlock()
}

// List returns the events, newest first.
func (e *Events) List() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Event, 0, min(e.n, len(e.ring)))
	for i := 1; i <= min(e.n, len(e.ring)); i++ {
		out = append(out, e.ring[(e.n-i)%len(e.ring)])
	}
	return out
}

// Status is the answer of /api/status.
type Status struct {
	Info
	Learn *learn.Stats `json:"learn"` // null when learning is off
}

// Findings is the answer of /api/findings.
type Findings struct {
	Total int             `json:"total"`
	Items []learn.Finding `json:"items"`
}

// Handler serves the API and the dashboard. An empty token means that access
// is controlled by the socket's file permissions.
func Handler(info Info, store *learn.Store, events *Events, token string) http.Handler {
	mux := http.NewServeMux()
	csp := policy(page)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", csp)
		w.Write(page)
	})
	api := func(pattern string, f func(r *http.Request) (any, int)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if token != "" && !allowed(r, token) {
				time.Sleep(300 * time.Millisecond) // slows down guessing
				reply(w, http.StatusUnauthorized, map[string]string{"error": "wrong or missing token"})
				return
			}
			v, code := f(r)
			reply(w, code, v)
		})
	}
	api("GET /api/status", func(r *http.Request) (any, int) {
		s := Status{Info: info}
		if store != nil {
			st := store.Stats()
			s.Learn = &st
		}
		return s, http.StatusOK
	})
	api("GET /api/events", func(r *http.Request) (any, int) {
		return map[string]any{"items": events.List()}, http.StatusOK
	})
	api("GET /api/findings", func(r *http.Request) (any, int) {
		out := Findings{Items: []learn.Finding{}}
		if store == nil {
			return out, http.StatusOK
		}
		want := r.URL.Query().Get("state")
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		if limit < 1 || limit > 500 {
			limit = 50
		}
		for _, f := range store.Findings() {
			if want != "" && want != "all" && f.State != want {
				continue
			}
			if out.Total >= offset && len(out.Items) < limit {
				out.Items = append(out.Items, f)
			}
			out.Total++
		}
		return out, http.StatusOK
	})
	api("POST /api/findings/{id}/{action}", func(r *http.Request) (any, int) {
		if store == nil {
			return map[string]string{"error": "learning is off (WAF_LEARN=off)"}, http.StatusConflict
		}
		f, err := store.Decide(r.PathValue("id"), r.PathValue("action"))
		switch {
		case errors.Is(err, learn.ErrUnknown):
			return map[string]string{"error": err.Error()}, http.StatusNotFound
		case err != nil:
			return map[string]string{"error": err.Error()}, http.StatusBadRequest
		}
		if err := store.Save(); err != nil {
			return map[string]string{"error": "applied, but not saved: " + err.Error()}, http.StatusInternalServerError
		}
		return f, http.StatusOK
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func allowed(r *http.Request, token string) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a, b := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(token))
	return ok && subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// policy allows exactly the inline script and style of the page.
func policy(html []byte) string {
	hash := func(tag string) string {
		m := regexp.MustCompile(`(?s)<` + tag + `>(.*?)</` + tag + `>`).FindSubmatch(html)
		if m == nil {
			return "'none'"
		}
		h := sha256.Sum256(m[1])
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	return "default-src 'none'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; script-src " + hash("script") + "; style-src " + hash("style")
}

// ErrNoToken is returned for a network address without a token.
var ErrNoToken = errors.New("WAF_ADMIN_ADDR needs WAF_ADMIN_TOKEN with at least 16 characters")

// ListenSocket opens the local socket that only the owner of the process can
// use.
func ListenSocket(name string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", name, time.Second); err == nil {
		c.Close()
		return nil, errors.New("another go-waf is using " + name)
	}
	os.Remove(name) // left over from a crash
	l, err := net.Listen("unix", name)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// ListenTCP opens the network address of the dashboard.
func ListenTCP(addr, token string) (net.Listener, error) {
	if len(token) < 16 {
		return nil, ErrNoToken
	}
	return net.Listen("tcp", addr)
}

// Serve runs the handler until the listener closes.
func Serve(l net.Listener, h http.Handler) error {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	return s.Serve(l)
}
