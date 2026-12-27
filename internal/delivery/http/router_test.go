package delivery_http

import (
	"compress/gzip"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/config"
	service_cache "github.com/jahrulnr/go-waf/internal/service/cache"
	service_waf "github.com/jahrulnr/go-waf/internal/service/waf"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

// site starts go-waf in front of a backend.
func site(t *testing.T, change func(*config.Config), backend http.HandlerFunc) (h http.Handler, backendURL string) {
	t.Helper()
	gin.SetMode(gin.ReleaseMode)
	logger.SetOutput(io.Discard)
	b := httptest.NewServer(backend)
	t.Cleanup(b.Close)
	c := &config.Config{HOST_DESTINATION: b.URL, USE_CACHE: true, CACHE_TTL: 3600, CACHE_MAX_MB: 8, CACHE_REMOVE_METHOD: "ban",
		CACHE_REMOVE_ALLOW_IP: "127.0.0.1", TRUSTED_PROXIES: "10.0.0.0/8"}
	if change != nil {
		change(c)
	}
	router, err := NewHttpRouter(c, service_cache.NewCacheService(c), nil).GetHandler()
	if err != nil {
		t.Fatal(err)
	}
	return router, b.URL
}

// recorder adds what Gin expects of a real connection.
type recorder struct{ *httptest.ResponseRecorder }

func (recorder) CloseNotify() <-chan bool { return nil }

func ask(h http.Handler, method, url string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, nil)
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "From" {
			r.RemoteAddr = headers[i+1] + ":1234"
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(recorder{w}, r)
	return w
}

func public(w http.ResponseWriter) { w.Header().Set("Cache-Control", "public, max-age=600") }

func TestCacheHitAndAge(t *testing.T) {
	var hits atomic.Int32
	h, _ := site(t, nil, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		public(w)
		w.Header().Set("Content-Type", "text/css")
		w.Header().Add("Link", "</a>")
		w.Header().Add("Link", "</b>")
		fmt.Fprint(w, "body")
	})
	for i, want := range []string{"MISS", "HIT", "HIT", "HIT"} { // a hit within the first second used to drop the entry
		w := ask(h, "GET", "http://a.example/x")
		if w.Header().Get("X-Cache") != want || w.Body.String() != "body" || w.Header().Get("Content-Type") != "text/css" || len(w.Header().Values("Link")) != 2 {
			t.Fatalf("request %d: %q %v", i, w.Body, w.Header())
		}
	}
	w := ask(h, "GET", "http://a.example/x", "If-None-Match", w304(h))
	if w.Code != 304 || w.Body.Len() != 0 {
		t.Errorf("If-None-Match: %d %q", w.Code, w.Body)
	}
	if w := ask(h, "HEAD", "http://a.example/x"); w.Code != 200 || w.Header().Get("X-Cache") != "HIT" || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d %v", w.Code, w.Header())
	}
	if hits.Load() != 1 {
		t.Errorf("the backend got %d requests", hits.Load())
	}
}

func w304(h http.Handler) string { return ask(h, "GET", "http://a.example/x").Header().Get("ETag") }

// Every page that is not cacheable used to be fetched twice.
func TestPrivatePageIsFetchedOnceAndNeverShared(t *testing.T) {
	var hits atomic.Int32
	h, _ := site(t, nil, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/cookie":
			public(w)
			w.Header().Set("Set-Cookie", "session="+r.URL.Query().Get("s"))
		case "/login":
			public(w)
		case "/vary":
			public(w)
			w.Header().Set("Vary", "Accept-Encoding, Cookie")
		case "/none":
			w.Header().Set("Cache-Control", "no-store")
		}
		fmt.Fprint(w, r.Header.Get("Cookie"), r.Header.Get("Authorization"))
	})
	for _, c := range []struct {
		path, header string
	}{{"/none", "Cookie"}, {"/cookie", "Cookie"}, {"/login", "Authorization"}, {"/vary", "Cookie"}} {
		hits.Store(0)
		for _, who := range []string{"alice", "bob"} {
			if got := ask(h, "GET", "http://a.example"+c.path, c.header, who).Body.String(); got != who {
				t.Errorf("%s: %s got the page of %q", c.path, who, got)
			}
		}
		if hits.Load() != 2 {
			t.Errorf("%s: the backend got %d requests for 2", c.path, hits.Load())
		}
	}
	ask(h, "GET", "http://a.example/vary")
	if w := ask(h, "GET", "http://a.example/vary"); w.Header().Get("X-Cache") != "HIT" {
		t.Error("visitors without a cookie do not share the page")
	}
}

func TestLinksFollowTheVisitorNotTheFirstRequest(t *testing.T) {
	var self string
	h, url := site(t, func(c *config.Config) { c.HOST = "shop.example"; c.HOST_DESTINATION += "/" }, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/go" {
			http.Redirect(w, r, self+"/there", http.StatusFound)
			return
		}
		public(w)
		fmt.Fprintf(w, `<a href="%s/next">%s</a>`, self, r.Host)
	})
	self = url
	ask(h, "GET", "http://evil.example/", "X-Forwarded-Proto", `https://evil.example"><script>`)
	w := ask(h, "GET", "http://shop.example/", "From", "10.0.0.1", "X-Forwarded-Proto", "https")
	if got, want := w.Body.String(), `<a href="https://shop.example/next">shop.example</a>`; got != want || w.Header().Get("X-Cache") != "HIT" {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if w := ask(h, "GET", "http://shop.example/go"); w.Code != 302 || w.Header().Get("Location") != "http://shop.example/there" {
		t.Errorf("redirect: %d %v", w.Code, w.Header())
	}
}

func TestHostsAndDevicesDoNotShareAPage(t *testing.T) {
	h, _ := site(t, func(c *config.Config) { c.DETECT_DEVICE, c.SPLIT_CACHE_BY_DEVICE = false, false }, func(w http.ResponseWriter, r *http.Request) {
		public(w)
		fmt.Fprint(w, r.Host)
	})
	for range 2 {
		for _, host := range []string{"one.example", "two.example"} {
			if got := ask(h, "GET", "http://"+host+"/").Body.String(); got != host {
				t.Errorf("%s got the page of %s", host, got)
			}
		}
	}
}

func TestConcurrentMissesAskTheBackendOnce(t *testing.T) {
	var hits atomic.Int32
	h, _ := site(t, nil, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(100 * time.Millisecond)
		if r.URL.Path == "/public" {
			public(w)
		}
		fmt.Fprint(w, "ok")
	})
	load := func(path string) {
		hits.Store(0)
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if w := ask(h, "GET", "http://a.example"+path); w.Code != 200 || w.Body.String() != "ok" {
					t.Errorf("%s: %d %q", path, w.Code, w.Body)
				}
			}()
		}
		wg.Wait()
	}
	if load("/public"); hits.Load() != 1 {
		t.Errorf("public page: %d requests", hits.Load())
	}
	load("/private")
	start := time.Now()
	if load("/private"); hits.Load() != 20 || time.Since(start) > time.Second {
		t.Errorf("private page: %d requests in %v", hits.Load(), time.Since(start))
	}
}

func TestClearCache(t *testing.T) {
	h, _ := site(t, nil, func(w http.ResponseWriter, r *http.Request) { public(w); fmt.Fprint(w, "x") })
	hit := func(url string) bool { return ask(h, "GET", url).Header().Get("X-Cache") == "HIT" }
	for _, u := range []string{"/blog", "/blog/1", "/about"} {
		ask(h, "GET", "http://a.example"+u)
	}
	// Only a trusted proxy may say who the client is.
	if w := ask(h, "BAN", "http://a.example/blog", "From", "198.51.100.7", "X-Forwarded-For", "127.0.0.1"); w.Code != 400 || !hit("http://a.example/blog") {
		t.Errorf("a stranger cleared the cache: %d", w.Code)
	}
	if w := ask(h, "BAN", "http://localhost/blog", "From", "10.0.0.1", "X-Forwarded-For", "127.0.0.1"); w.Code != 200 {
		t.Errorf("an allowed client behind the proxy got %d", w.Code)
	}
	if hit("http://a.example/blog") || !hit("http://a.example/blog/1") {
		t.Error("clearing one page removed the wrong ones")
	}
	ask(h, "BAN", "http://localhost/blog?is_prefix=true", "From", "127.0.0.1")
	if hit("http://a.example/blog/1") || !hit("http://a.example/about") {
		t.Error("clearing a prefix removed the wrong pages")
	}
}

func TestLargeAndLiveResponsesStream(t *testing.T) {
	next := make(chan bool)
	h, _ := site(t, func(c *config.Config) { c.ENABLE_GZIP, c.GZIP_COMPRESSION_LEVEL = true, 6 }, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lines" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			for range 5 {
				fmt.Fprintln(w, strings.Repeat("x", 9999))
				w.(http.Flusher).Flush()
			}
			return
		}
		if r.URL.Path == "/large" {
			public(w)
			w.Header().Set("Content-Type", "application/zip")
			for range 9 {
				w.Write(make([]byte, 1<<20))
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		<-next
	})
	s := httptest.NewServer(h)
	defer s.Close()
	defer close(next)
	resp, err := http.Get(s.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 9)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "data: 1\n\n" {
		t.Errorf("first event: %q %v", first, err)
	}
	for path, size := range map[string]int64{"/large": 9 << 20, "/lines": 50000} {
		resp, err := http.Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
			t.Errorf("%s: %d bytes, want %d, %v", path, n, size, err)
		}
		resp.Body.Close()
	}
}

func TestMethodsQueriesAndErrorsPassThrough(t *testing.T) {
	h, _ := site(t, func(c *config.Config) { c.HOST_DESTINATION += "/base/" }, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/missing") {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("X-Seen", r.Method+" "+r.RequestURI)
		fmt.Fprint(w, "x")
	})
	for _, c := range [][3]string{
		{"PROPFIND", "/dav", "PROPFIND /base/dav"},
		{"HEAD", "/a?x=1", "GET /base/a?x=1"}, // the query used to be dropped
		{"GET", "/a%2Fb/", "GET /base/a%2Fb/"},
		{"POST", "/a?b;c", "POST /base/a?b;c"},
	} {
		if w := ask(h, c[0], "http://a.example"+c[1]); w.Header().Get("X-Seen") != c[2] || w.Code != 200 {
			t.Errorf("%s %s: %d %q, want %q", c[0], c[1], w.Code, w.Header().Get("X-Seen"), c[2])
		}
	}
	if w := ask(h, "GET", "http://a.example/missing"); w.Code != 404 || w.Body.Len() != 0 {
		t.Errorf("empty 404: %d %q", w.Code, w.Body)
	}
}

func TestSchemeOverTLS(t *testing.T) {
	var self string
	h, url := site(t, nil, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, self) })
	self = url
	r := httptest.NewRequest("GET", "https://a.example/", nil)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.ServeHTTP(recorder{w}, r)
	if w.Body.String() != "https://a.example" {
		t.Errorf("got %s", w.Body)
	}
}

func TestConnectionsAreUsedAgain(t *testing.T) {
	seen := sync.Map{}
	h, _ := site(t, nil, func(w http.ResponseWriter, r *http.Request) { seen.Store(r.RemoteAddr, true); fmt.Fprint(w, "x") })
	for i := range 20 {
		ask(h, "GET", fmt.Sprintf("http://a.example/%d", i))
	}
	n := 0
	seen.Range(func(any, any) bool { n++; return true })
	if n > 2 {
		t.Errorf("20 requests opened %d connections", n)
	}
}

func TestBadConfigIsReported(t *testing.T) {
	for _, c := range []*config.Config{{HOST_DESTINATION: "app:3000"}, {HOST_DESTINATION: "http://app", TRUSTED_PROXIES: "x"}} {
		if _, err := NewHttpRouter(c, service_cache.NewCacheService(c), nil).GetHandler(); err == nil {
			t.Errorf("%+v was accepted", *c)
		}
	}
}

func TestGzip(t *testing.T) {
	page := strings.Repeat("hello ", 1000)
	h, _ := site(t, func(c *config.Config) {
		c.ENABLE_GZIP, c.GZIP_COMPRESSION_LEVEL, c.GZIP_MIN_CONTENT_LENGTH = true, 6, 1024
	}, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/public") {
			public(w)
		}
		w.Header().Set("Content-Type", "text/html")
		if strings.HasSuffix(r.URL.Path, "large") {
			fmt.Fprint(w, page)
		} else if strings.HasSuffix(r.URL.Path, "small") {
			fmt.Fprint(w, "hi")
		} else {
			w.WriteHeader(404)
		}
	})
	s := httptest.NewServer(h)
	defer s.Close()
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	for _, path := range []string{"/large", "/small", "/public/large", "/public/large", "/public/small", "/public/small", "/none"} {
		for _, method := range []string{"GET", "HEAD"} {
			for _, accept := range []string{"gzip", ""} {
				r, _ := http.NewRequest(method, s.URL+path, nil)
				r.Header.Set("Accept-Encoding", accept)
				resp, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				name := fmt.Sprintf("%s %s accepting %q", method, path, accept)
				body := string(raw)
				if resp.Header.Get("Content-Encoding") == "gzip" && method == "GET" {
					z, err := gzip.NewReader(strings.NewReader(body))
					if err != nil {
						t.Errorf("%s: says gzip and is not", name)
						continue
					}
					b, _ := io.ReadAll(z)
					body = string(b)
				}
				want, status := "", 200
				switch {
				case path == "/none":
					status = 404
				case strings.HasSuffix(path, "large"):
					want = page
				default:
					want = "hi"
				}
				if method == "HEAD" {
					want = ""
				}
				if err != nil || body != want || resp.StatusCode != status {
					t.Errorf("%s: %d, %d bytes, want %d, %d bytes (%v)", name, resp.StatusCode, len(body), status, len(want), err)
				}
				if zipped := resp.Header.Get("Content-Encoding") == "gzip"; method == "GET" && zipped != (want == page && accept == "gzip") {
					t.Errorf("%s: compressed=%v", name, zipped)
				}
			}
		}
	}
}

func TestBackendAndRateLimitSeeTheRightClient(t *testing.T) {
	h, _ := site(t, func(c *config.Config) {
		c.USE_CACHE, c.CLOUDFLARE_DETECT = false, true
		c.USE_RATELIMIT, c.RATELIMIT_SECOND, c.RATELIMIT_MAX = true, 60, 2
	}, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Header.Get("X-Go-Waf-Client-Ip"), r.Header.Get("X-Forwarded-For"))
	})
	const edge = "162.158.10.20"
	for i := range 6 { // six visitors behind one address of Cloudflare
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		w := ask(h, "GET", "http://a.example/", "From", "10.0.0.1", "X-Forwarded-For", ip+", "+edge, "CF-Connecting-IP", ip)
		if w.Code != 200 || w.Body.String() != ip+", "+edge+", 10.0.0.1" {
			t.Errorf("visitor %s: %d %q", ip, w.Code, w.Body)
		}
	}
	code := 0
	for i := range 4 { // one visitor who invents a new address each time
		code = ask(h, "GET", "http://a.example/", "From", "10.0.0.1", "X-Forwarded-For", fmt.Sprintf("203.0.113.%d, 198.51.100.77", i),
			"CF-Connecting-IP", fmt.Sprintf("203.0.113.%d", i), "X-Go-Waf-Client-Ip", fmt.Sprintf("203.0.113.%d", i)).Code
	}
	if code != 429 {
		t.Errorf("the rate limit was avoided: %d", code)
	}
}

// A form that turns out to be hostile after the inspected part is stopped on
// its way: the visitor gets a 403 and the backend never sees a whole request.
func TestHostileFormStopsMidway(t *testing.T) {
	gin.SetMode(gin.ReleaseMode)
	logger.SetOutput(io.Discard)
	var whole, broken atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			broken.Add(1)
			return
		}
		whole.Add(1)
	}))
	defer backend.Close()
	c := &config.Config{HOST_DESTINATION: backend.URL, USE_WAF: true, WAF_ENGINE: "score", WAF_SCORE_THRESHOLD: 5, WAF_LEARN: "off", WAF_PROTECT_PHP: true, WAF_BODY_LIMIT: 64 << 10,
		WAF_CONFIG: "../../../config/keywords.yml"}
	router, err := NewHttpRouter(c, service_cache.NewCacheService(c), service_waf.NewWAFService(c, c.WAF_CONFIG)).GetHandler()
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(router)
	defer front.Close()
	part := func(name, value string) string {
		return "--x\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	file := part("file", strings.Repeat("a", 5<<20))
	for body, want := range map[string]int{
		file + part("note", "hi") + "--x--\r\n":                        200,
		file + part("PHP_SESSION_UPLOAD_PROGRESS", "hi") + "--x--\r\n": 403,
		file + part("a"+strings.Repeat("[]", 40), "hi") + "--x--\r\n":  403,
	} {
		for _, chunked := range []bool{false, true} {
			var rd io.Reader = strings.NewReader(body)
			if chunked {
				rd = io.MultiReader(rd)
			}
			res, err := http.Post(front.URL+"/upload.php", "multipart/form-data; boundary=x", rd)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != want {
				t.Errorf("got %d, want %d (chunked %v)", res.StatusCode, want, chunked)
			}
		}
	}
	time.Sleep(50 * time.Millisecond)
	if whole.Load() != 2 {
		t.Errorf("the backend saw %d whole requests, %d broken ones", whole.Load(), broken.Load())
	}
}

func TestBackendReceivesTrustedPublicScheme(t *testing.T) {
	h, _ := site(t, func(c *config.Config) { c.USE_CACHE = false }, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" {
			http.Redirect(w, r, "https://shop.example/", http.StatusMovedPermanently)
			return
		}
		fmt.Fprint(w, r.Header.Get("X-Forwarded-Proto"))
	})
	w := ask(h, "GET", "http://shop.example/", "From", "10.0.0.2", "X-Forwarded-Proto", "https")
	if w.Code != http.StatusOK || w.Body.String() != "https" {
		t.Fatalf("trusted HTTPS proxy: status=%d body=%q", w.Code, w.Body.String())
	}
	w = ask(h, "GET", "http://shop.example/", "From", "203.0.113.7", "X-Forwarded-Proto", "https")
	if w.Code != http.StatusMovedPermanently {
		t.Fatalf("untrusted spoofed header: status=%d", w.Code)
	}
	w = ask(h, "GET", "https://shop.example/", "From", "203.0.113.7", "X-Forwarded-Proto", "http")
	if w.Code != http.StatusOK || w.Body.String() != "https" {
		t.Fatalf("direct TLS: status=%d body=%q", w.Code, w.Body.String())
	}
	w = ask(h, "GET", "http://shop.example/", "From", "10.0.0.2", "X-Forwarded-Proto", "https, http")
	if w.Code != http.StatusMovedPermanently {
		t.Fatalf("invalid scheme: status=%d", w.Code)
	}
}
