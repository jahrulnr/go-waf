package clientip

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const private = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"

// The usual chain: visitor (perhaps through Cloudflare) -> nginx on the same
// server -> go-waf. nginx adds the address it saw to X-Forwarded-For.
func TestClient(t *testing.T) {
	const visitor, edge, edge6, forged = "198.51.100.7", "162.158.10.20", "2606:4700::1", "203.0.113.99"
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	const xff, cf = "X-Forwarded-For", "CF-Connecting-IP"
	for _, c := range []struct {
		name, peer string
		h          http.Header
		want       string
		off        bool
	}{
		{"nginx, direct", "172.18.0.2", h(xff, visitor), visitor, false},
		{"nginx, through Cloudflare", "172.18.0.2", h(xff, visitor+", "+edge, cf, visitor), visitor, false},
		{"nginx, through Cloudflare over IPv6", "172.18.0.2", h(xff, "2001:db8:1::5, "+edge6, cf, "2001:db8:1::5"), "2001:db8:1::5", false},
		{"Cloudflare connects to go-waf itself", edge, h(xff, visitor, cf, visitor), visitor, false},
		{"visitor connects to go-waf itself", visitor, h(), visitor, false},
		{"two proxies of your own", "10.0.0.5", h(xff, visitor+", 10.0.0.9"), visitor, false},
		{"only X-Real-IP", "10.0.0.5", h("X-Real-IP", visitor), visitor, false},
		{"nginx on the server itself", "127.0.0.1", h(), "127.0.0.1", false},
		{"mapped IPv4", "::ffff:172.18.0.2", h(xff, "::ffff:"+visitor), visitor, false},

		{"direct, forged X-Forwarded-For", "172.18.0.2", h(xff, "127.0.0.1, "+visitor), visitor, false},
		{"direct, forged Cloudflare address", "172.18.0.2", h(xff, forged+", "+edge+", "+visitor, cf, forged), visitor, false},
		{"direct, forged CF-Connecting-IP", "172.18.0.2", h(xff, visitor, cf, forged), visitor, false},
		{"no nginx, everything forged", visitor, h(xff, forged+", "+edge, cf, forged, "X-Real-IP", forged), visitor, false},
		{"forged in a second header line", "172.18.0.2", h(xff, forged, xff, visitor), visitor, false},
		{"Cloudflare, forged X-Forwarded-For", "172.18.0.2", h(xff, "127.0.0.1, "+visitor+", "+edge, cf, visitor), visitor, false},
		{"Cloudflare Worker of a stranger", "172.18.0.2", h(xff, forged+", "+edge, cf, forged, "CF-Worker", "evil.example"), edge, false},
		{"a private address through Cloudflare", "172.18.0.2", h(xff, "127.0.0.1, "+edge, cf, "127.0.0.1"), edge, false},
		{"Cloudflare without the header", "172.18.0.2", h(xff, forged+", "+edge), edge, false},
		{"two CF-Connecting-IP", "172.18.0.2", h(xff, visitor+", "+edge, cf, forged, cf, visitor), edge, false},
		{"rubbish", "172.18.0.2", h(xff, "x, "+visitor), visitor, false},
		{"rubbish at the end", "172.18.0.2", h(xff, visitor+", x"), "172.18.0.2", false},

		{"switched off", "172.18.0.2", h(xff, visitor+", "+edge, cf, visitor), edge, true},
	} {
		r, err := New(private, !c.off, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.refresh.Do(func() {}) // no network in tests
		q := httptest.NewRequest("GET", "/", nil)
		q.Header = c.h
		q.RemoteAddr = c.peer + ":999"
		if strings.Contains(c.peer, ":") {
			q.RemoteAddr = "[" + c.peer + "]:999"
		}
		if got := r.Client(q).String(); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestRefreshKeepsTheOldListWhenItFails(t *testing.T) {
	v4 := "192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n104.16.0.0/13\n104.24.0.0/14"
	v6 := "2400:cb00::/32\n2606:4700::/32\n2803:f800::/32"
	answers := map[string]string{"/4": v4, "/6": v6}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if answers[r.URL.Path] == "500" {
			w.WriteHeader(500)
		}
		fmt.Fprint(w, answers[r.URL.Path])
	}))
	r, err := New("", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.sources = []string{s.URL + "/4", s.URL + "/6"}
	old := r.cf.Load()
	for name, bad := range map[string]string{"empty": "", "page": "<html>", "short": "104.16.0.0/13", "everything": v4 + "\n0.0.0.0/0", "private": v4 + "\n10.0.0.0/12", "error": "500"} {
		answers["/4"] = bad
		if err := r.update(); err == nil || r.cf.Load() != old {
			t.Errorf("%s: %v", name, err)
		}
	}
	answers["/4"] = v4
	if err := r.update(); err != nil || len(*r.cf.Load()) != 8 {
		t.Errorf("good list: %v, %d networks", err, len(*r.cf.Load()))
	}
	good := r.cf.Load()
	s.Close()
	if err := r.update(); err == nil || r.cf.Load() != good {
		t.Errorf("no network: %v", err)
	}
}

func TestBadProxyList(t *testing.T) {
	if _, err := New("10.0.0.0/8, x", true, nil); err == nil {
		t.Error("accepted")
	}
}
