// Package clientip finds out who sent a request when proxies stand in between.
// It never believes a header that a visitor could have written himself.
package clientip

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed cloudflare.txt
var shipped string

// Header carries the result inside go-waf. It is overwritten on every request
// and never reaches the backend.
const Header = "X-Go-Waf-Client-Ip"

type list []netip.Prefix

func (l list) contains(ip netip.Addr) bool {
	for _, p := range l {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Resolver finds the client of a request.
type Resolver struct {
	trusted list
	detect  bool // recognise Cloudflare by its addresses
	cf      atomic.Pointer[list]

	refresh sync.Once
	sources []string
	log     func(message string, detail any)
}

// New returns a resolver. proxies is a comma-separated list of the networks of
// your own proxies. With cloudflare a hop with an address of Cloudflare is
// asked for the visitor behind it.
func New(proxies string, cloudflare bool, log func(message string, detail any)) (*Resolver, error) {
	r := &Resolver{detect: cloudflare, log: log, sources: []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"}}
	for _, s := range strings.Split(proxies, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, e := netip.ParseAddr(s)
			if e != nil {
				return nil, err
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		r.trusted = append(r.trusted, p.Masked())
	}
	l, err := parse(shipped)
	if err != nil {
		return nil, err
	}
	r.cf.Store(&l)
	return r, nil
}

// Client returns the address of the visitor, or of the last hop that can be
// believed.
func (r *Resolver) Client(q *http.Request) netip.Addr {
	hop := r.hop(q)
	if !r.detect || !r.cf.Load().contains(hop) {
		return hop
	}
	r.refresh.Do(func() { go r.keepFresh() })
	// Cloudflare writes CF-Connecting-IP itself, so a visitor cannot choose it.
	// The exception is a request that somebody's Worker sends to a site that is
	// not behind Cloudflare; Cloudflare marks those with CF-Worker.
	values := q.Header.Values("CF-Connecting-IP")
	if len(values) != 1 || len(q.Header.Values("CF-Worker")) > 0 {
		return hop
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil {
		return hop
	}
	if ip = ip.Unmap(); !ip.IsGlobalUnicast() || ip.IsPrivate() || r.trusted.contains(ip) {
		return hop // nobody reaches Cloudflare from such an address
	}
	return ip.WithZone("")
}

// hop walks back from the connection through your own proxies. Each of them
// adds the address it saw at the end of X-Forwarded-For.
func (r *Resolver) hop(q *http.Request) netip.Addr {
	peer, err := netip.ParseAddrPort(q.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := peer.Addr().Unmap().WithZone("")
	if !r.trusted.contains(ip) {
		return ip
	}
	chain := strings.Join(q.Header.Values("X-Forwarded-For"), ",")
	if strings.TrimSpace(chain) == "" {
		chain = q.Header.Get("X-Real-IP")
	}
	for chain != "" && r.trusted.contains(ip) {
		i := strings.LastIndexByte(chain, ',')
		next, err := netip.ParseAddr(strings.TrimSpace(chain[i+1:]))
		if err != nil {
			break
		}
		ip = next.Unmap().WithZone("")
		chain = chain[:max(i, 0)]
	}
	return ip
}

// TrustedPeer reports whether the immediate sender may supply proxy headers.
func (r *Resolver) TrustedPeer(q *http.Request) bool {
	peer, err := netip.ParseAddrPort(q.RemoteAddr)
	if err != nil {
		return false
	}
	ip := peer.Addr().Unmap().WithZone("")
	return r.trusted.contains(ip) || (r.detect && r.cf.Load().contains(ip))
}

// Ignored tells whether X-Forwarded-For came from a sender that is neither
// trusted nor Cloudflare, which is a mistake when that sender is your proxy.
func (r *Resolver) Ignored(q *http.Request) bool {
	peer, err := netip.ParseAddrPort(q.RemoteAddr)
	return err == nil && q.Header.Get("X-Forwarded-For") != "" && !r.trusted.contains(peer.Addr().Unmap()) && !r.cf.Load().contains(peer.Addr().Unmap())
}

func parse(text string) (list, error) {
	var l list
	v4, v6 := 0, 0
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return nil, err
		}
		if a := p.Addr(); !a.IsGlobalUnicast() || a.IsPrivate() || (a.Is4() && p.Bits() < 10) || (a.Is6() && p.Bits() < 24) {
			return nil, fmt.Errorf("%s cannot be a network of Cloudflare", p)
		}
		if p.Addr().Is4() {
			v4++
		} else {
			v6++
		}
		l = append(l, p.Masked())
	}
	if v4 < 5 || v6 < 3 {
		return nil, errors.New("the list is too short")
	}
	return l, nil
}

// keepFresh starts when Cloudflare is seen for the first time, so a site
// without it never asks. The old list stays when anything goes wrong.
func (r *Resolver) keepFresh() {
	time.Sleep(time.Minute)
	for {
		if err := r.update(); err != nil && r.log != nil {
			r.log("the list of Cloudflare's networks was not refreshed, the last one stays in use", err)
		}
		time.Sleep(24 * time.Hour)
	}
}

func (r *Resolver) update() error {
	c := &http.Client{Timeout: 20 * time.Second}
	var text strings.Builder
	for _, u := range r.sources {
		resp, err := c.Get(u)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: %s", u, resp.Status)
		}
		text.Write(b)
		text.WriteByte('\n')
	}
	l, err := parse(text.String())
	if err != nil {
		return err
	}
	r.cf.Store(&l)
	return nil
}
