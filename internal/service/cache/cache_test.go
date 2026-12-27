package service_cache

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
)

func key(t *testing.T, raw, device, host string) service.CacheKey {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return service.NewCacheKey(u, device, host)
}

func TestPagesDoNotShareAKey(t *testing.T) {
	long := "/" + strings.Repeat("a", 300)
	pages := []service.CacheKey{
		key(t, "/a/b", "", ""), key(t, "/a_b", "", ""), key(t, "/a%2Fb", "", ""), key(t, "/a?b", "", ""), key(t, "/a", "", ""),
		key(t, "/a?x;y", "", ""), key(t, "/a?x=1", "", ""), key(t, "/a:b", "", ""), key(t, "/a", "mobile", ""), key(t, "/a", "desktop", ""),
		key(t, "/a", "", "one.example"), key(t, "/a", "", "two.example"), key(t, long+"1", "", ""), key(t, long+"2", "", ""),
	}
	seen := map[string]service.CacheKey{}
	for _, p := range pages {
		k := fullKey(p)
		if old, ok := seen[k]; ok {
			t.Errorf("%v and %v share the key %s", old, p, k)
		}
		if len(k) > 240 || strings.ContainsAny(k, `/\?*:<>|" `) {
			t.Errorf("%q is not a safe file name", k)
		}
		seen[k] = p
	}
	if fullKey(key(t, "/a?x=1&y=2", "", "")) != fullKey(key(t, "/a?y=2&x=1", "", "")) {
		t.Error("the order of parameters changes the key")
	}
}

func TestPurge(t *testing.T) {
	long := "/blog/" + strings.Repeat("a", 300)
	pages := []service.CacheKey{
		key(t, "/blog", "", ""), key(t, "/blog", "mobile", "one.example"), key(t, "/blog", "desktop", "two.example"),
		key(t, "/blog/1", "mobile", ""), key(t, long, "", ""), key(t, "/about", "", ""),
	}
	left := func(raw string, prefix bool) (out []string) {
		c := NewCacheService(&config.Config{CACHE_MAX_MB: 1})
		for _, p := range pages {
			c.Set(p, []byte("x"), time.Hour)
		}
		u, _ := url.Parse(raw)
		c.Purge(u, prefix)
		for _, p := range pages {
			if _, ok := c.Get(p); ok {
				out = append(out, p.Path)
			}
		}
		return
	}
	if got := left("/blog", false); len(got) != 3 || got[0] != "/blog/1" {
		t.Errorf("after purging /blog: %.80v", got)
	}
	if got := left("/blog", true); len(got) != 1 || got[0] != "/about" {
		t.Errorf("after purging /blog*: %.80v", got)
	}
	if got := left(long, false); len(got) != 5 {
		t.Errorf("after purging a long path: %.80v", got)
	}
}

func TestRedisSettings(t *testing.T) {
	m := miniredis.RunT(t)
	m.RequireUserAuth("waf", "secret")
	p := key(t, "/a", "", "")
	c := NewCacheService(&config.Config{CACHE_DRIVER: "redis", REDIS_ADDR: m.Addr(), REDIS_USER: "waf", REDIS_PASS: "secret", REDIS_DB: 3})
	c.Set(p, []byte("x"), time.Hour)
	if _, ok := c.Get(p); !ok || len(m.DB(3).Keys()) != 1 || len(m.DB(0).Keys()) != 0 {
		t.Errorf("found %v, keys in 3: %v, in 0: %v", ok, m.DB(3).Keys(), m.DB(0).Keys())
	}
	wrong := NewCacheService(&config.Config{CACHE_DRIVER: "redis", REDIS_ADDR: m.Addr(), REDIS_USER: "waf", REDIS_PASS: "wrong", REDIS_DB: 3})
	if _, ok := wrong.Get(p); ok {
		t.Error("read with a wrong password")
	}
	u, _ := url.Parse("/a")
	if wrong.Purge(u, false) == nil || c.Purge(u, false) != nil || len(m.DB(3).Keys()) != 0 {
		t.Error("purge: a wrong password must fail and the right one must work")
	}
}
