package delivery_http

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/testredis"
)

func onRedis(addr string) func(*config.Config) {
	return func(c *config.Config) { c.CACHE_DRIVER, c.REDIS_ADDR, c.CACHE_TTL = "redis", addr, 1 }
}

func TestRedisThroughTheProxy(t *testing.T) {
	testredis.Each(t, func(t *testing.T, s *testredis.Server) {
		ctx := context.Background()
		binary := bytes.Repeat([]byte{0, 1, 0xff, 0xfe, '\r', '\n', '$', '*'}, 1<<20) // 8 MB
		var hits atomic.Int32
		h, _ := site(t, onRedis(s.Addr), func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			switch r.URL.Path {
			case "/private":
				w.Header().Set("Cache-Control", "private")
			case "/cookie":
				public(w)
				w.Header().Set("Set-Cookie", "session=1")
			case "/missing":
				public(w)
				w.WriteHeader(404)
			case "/binary":
				public(w)
				w.Header().Set("Content-Type", "image/png")
				w.Write(binary)
				return
			default:
				public(w)
			}
			fmt.Fprintf(w, "%s for %s", r.URL, r.Header.Get("Authorization"))
		})
		get := func(target, cache string, headers ...string) *httptest.ResponseRecorder {
			t.Helper()
			w := ask(h, "GET", "http://a.example"+target, headers...)
			if got := w.Header().Get("X-Cache"); cache != "" && (got == "HIT") != (cache == "HIT") {
				t.Errorf("%s: X-Cache is %q, want %s", target, got, cache)
			}
			return w
		}
		get("/page", "MISS")
		if w := get("/page", "HIT"); w.Body.String() != "/page for " {
			t.Errorf("%q", w.Body)
		}
		get("/binary", "MISS")
		if w := get("/binary", "HIT"); !bytes.Equal(w.Body.Bytes(), binary) || w.Header().Get("Content-Type") != "image/png" {
			t.Errorf("the image changed: %d bytes", w.Body.Len())
		}

		// Nothing personal ever reaches Redis.
		for i := 0; i < 2; i++ {
			get("/private", "MISS")
			get("/cookie", "MISS")
			get("/missing", "MISS")
			get("/page-of-a-user", "MISS", "Authorization", "Basic c2VjcmV0")
		}
		keys, _ := s.Client.Keys(ctx, "*").Result()
		if len(keys) != 2 {
			t.Errorf("stored: %v", keys)
		}
		for _, k := range keys {
			if ttl := s.Client.PTTL(ctx, k).Val(); ttl <= 0 || ttl > time.Second {
				t.Errorf("%s stays for %v", k, ttl)
			}
		}

		s.Pass(1100 * time.Millisecond)
		get("/page", "MISS")
		get("/page", "HIT")

		// Purging leaves the keys of other programs in the same Redis alone.
		s.Client.Set(ctx, "other:/page", "keep", 0)
		s.Client.Set(ctx, "gowaf", "keep", 0)
		get("/pages/1", "")
		get("/about", "")
		if w := ask(h, "BAN", "http://a.example/page", "From", "127.0.0.1"); w.Code != 200 {
			t.Errorf("BAN: %d", w.Code)
		}
		get("/pages/1", "HIT")
		get("/page", "MISS")
		ask(h, "BAN", "http://a.example/?is_prefix=true", "From", "127.0.0.1")
		if keys, _ = s.Client.Keys(ctx, "*").Result(); len(keys) != 2 {
			t.Errorf("left after purging everything: %v", keys)
		}
	})
}

// Without Redis the site is slower, not down.
func TestSiteWorksWithoutRedis(t *testing.T) {
	backend := func(w http.ResponseWriter, r *http.Request) { public(w); fmt.Fprint(w, "page") }
	check := func(t *testing.T, h http.Handler, limit time.Duration) {
		t.Helper()
		start := time.Now()
		for i := 0; i < 20; i++ {
			if w := ask(h, "GET", fmt.Sprintf("http://a.example/x%d", i)); w.Code != 200 || w.Body.String() != "page" {
				t.Fatalf("%d %q", w.Code, w.Body)
			}
		}
		if d := time.Since(start); d > limit {
			t.Errorf("20 pages took %v", d)
		}
	}
	t.Run("hangs", func(t *testing.T) {
		h, _ := site(t, onRedis(testredis.Silent(t)), backend)
		check(t, h, 4*time.Second)
		var wg sync.WaitGroup // many visitors at once must not queue up
		start := time.Now()
		for i := 0; i < 200; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ask(h, "GET", fmt.Sprintf("http://a.example/y%d", i))
			}()
		}
		wg.Wait()
		if d := time.Since(start); d > 4*time.Second {
			t.Errorf("200 visitors waited %v", d)
		}
	})
	testredis.Each(t, func(t *testing.T, s *testredis.Server) {
		s.Stop() // not there at the start
		h, _ := site(t, func(c *config.Config) { onRedis(s.Addr)(c); c.CACHE_TTL = 60 }, backend)
		check(t, h, 2*time.Second)
		if w := ask(h, "BAN", "http://a.example/x1", "From", "127.0.0.1"); w.Code == 200 {
			t.Errorf("a purge that did not happen says %d %s", w.Code, w.Body)
		}
		s.Restart()
		until := func(want string) {
			t.Helper()
			for end := time.Now().Add(15 * time.Second); ask(h, "GET", "http://a.example/back").Header().Get("X-Cache") != want; time.Sleep(100 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("the cache does not get to %s", want)
				}
			}
		}
		until("HIT") // used again without a restart
		s.Stop()     // and gone in the middle
		check(t, h, 2*time.Second)
		if w := ask(h, "GET", "http://a.example/back"); w.Code != 200 || w.Body.String() != "page" {
			t.Errorf("%d %q", w.Code, w.Body)
		}
		s.Restart()
		until("HIT")
		if w := ask(h, "BAN", "http://a.example/back", "From", "127.0.0.1"); w.Code != 200 || !strings.Contains(w.Body.String(), "OK") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})
}
