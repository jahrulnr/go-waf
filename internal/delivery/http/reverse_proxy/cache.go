package http_reverseproxy_handler

import (
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	"github.com/jahrulnr/go-waf/pkg/logger"
	"github.com/vmihailenco/msgpack"
)

// entry is a stored response.
type entry struct {
	Headers http.Header       `msgpack:"h"`
	Body    []byte            `msgpack:"b"`
	ETag    string            `msgpack:"e"`
	Stored  int64             `msgpack:"s"`
	Vary    map[string][]byte `msgpack:"v"` // the request headers that the response depends on, hashed
}

// mayUseCache says whether an answer to this request can be shared at all.
func mayUseCache(r *http.Request) bool {
	h := r.Header
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		h.Get("Authorization") == "" && h.Get("Range") == "" && h.Get("Upgrade") == ""
}

func (h *Handler) cacheKey(c *gin.Context) service.CacheKey {
	device, host := "", ""
	if h.config.DETECT_DEVICE && h.config.SPLIT_CACHE_BY_DEVICE {
		device = c.GetHeader("X-Device")
	}
	if h.config.HOST == "" {
		host = strings.ToLower(c.Request.Host) // the backend answers per host
	}
	return service.NewCacheKey(c.Request.URL, device, host)
}

func hash(values []string) []byte {
	sum := sha256.Sum256([]byte(strings.Join(values, "\x00")))
	return sum[:16]
}

// cacheable says whether a response may be stored, and which request headers
// have to be the same for the next visitor to get it.
func (h *Handler) cacheable(ex *exchange, r *http.Response) (vary map[string][]byte, ok bool) {
	if ex.key == nil || r.StatusCode != http.StatusOK || !isExternallyCacheable(r.Header.Get("Cache-Control")) || len(r.Header.Values("Set-Cookie")) > 0 {
		return nil, false
	}
	for _, name := range strings.Split(strings.Join(r.Header.Values("Vary"), ","), ",") {
		switch name = http.CanonicalHeaderKey(strings.TrimSpace(name)); name {
		case "", "Accept-Encoding": // the backend is never asked for a compressed body
		case "User-Agent": // the cache is split into mobile and desktop
		case "*":
			return nil, false
		default:
			if vary == nil {
				vary = map[string][]byte{}
			}
			vary[name] = hash(r.Request.Header.Values(name))
		}
	}
	return vary, true
}

func (h *Handler) store(key service.CacheKey, vary map[string][]byte, headers http.Header, body []byte) {
	data, err := msgpack.Marshal(&entry{Headers: headers, Body: body, ETag: headers.Get("ETag"), Stored: time.Now().Unix(), Vary: vary})
	if err != nil {
		logger.Logger("cannot store a response", err).Error()
		return
	}
	h.cacheDriver.Set(key, data, time.Duration(h.config.CACHE_TTL)*time.Second)
}

func (h *Handler) serveFromCache(c *gin.Context, ex *exchange, key service.CacheKey) bool {
	data, ok := h.cacheDriver.Get(key)
	if !ok {
		return false
	}
	var e entry
	if err := msgpack.Unmarshal(data, &e); err != nil {
		logger.Logger("cannot read a stored response", err).Error()
		return false
	}
	for name, want := range e.Vary {
		if string(hash(c.Request.Header.Values(name))) != string(want) {
			return false
		}
	}

	out := c.Writer.Header()
	for name, values := range e.Headers {
		out[name] = values
	}
	for _, name := range []string{"Via", "Server", "X-Varnish", "Content-Length"} {
		out.Del(name)
	}
	out.Set("X-Cache", "HIT")
	out.Set("X-Age", strconv.FormatInt(max(time.Now().Unix()-e.Stored, 0), 10))
	switch {
	case etagMatches(ex.ifNoneMatch, e.ETag):
		c.Status(http.StatusNotModified)
	case ex.head:
		c.Status(http.StatusOK)
	default:
		body := h.rewrite(e.Body, ex)
		out.Set("Content-Length", strconv.Itoa(len(body)))
		c.Data(http.StatusOK, e.Headers.Get("Content-Type"), body)
	}
	return true
}

// flights lets one request fetch a page that is not cached yet, while the
// others for the same page wait for it.
type flights struct {
	mu      sync.Mutex
	running map[service.CacheKey]chan struct{}
	private map[service.CacheKey]time.Time // pages that could not be cached: nobody waits for those
}

const privateFor = time.Minute

// join returns leader=true for the request that has to fetch the page. It
// calls done as soon as it knows whether the page was cached.
func (f *flights) join(key service.CacheKey) (leader bool, wait <-chan struct{}, done func(cached bool)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.running == nil {
		f.running, f.private = map[service.CacheKey]chan struct{}{}, map[service.CacheKey]time.Time{}
	}
	if time.Since(f.private[key]) < privateFor {
		return true, nil, func(cached bool) {
			if cached {
				f.mu.Lock()
				delete(f.private, key)
				f.mu.Unlock()
			}
		}
	}
	if ch, ok := f.running[key]; ok {
		return false, ch, nil
	}
	ch := make(chan struct{})
	f.running[key] = ch
	var once sync.Once
	return true, nil, func(cached bool) {
		once.Do(func() {
			f.mu.Lock()
			defer f.mu.Unlock()
			delete(f.running, key)
			if cached {
				delete(f.private, key)
			} else {
				if len(f.private) >= 10000 {
					clear(f.private)
				}
				f.private[key] = time.Now()
			}
			close(ch)
		})
	}
}
