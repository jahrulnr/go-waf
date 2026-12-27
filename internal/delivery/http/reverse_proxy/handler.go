package http_reverseproxy_handler

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	"github.com/jahrulnr/go-waf/internal/waf/shape"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

const (
	maxBinary = 8 << 20  // larger downloads stream through
	maxText   = 64 << 20 // pages up to this size get their links rewritten
)

type Handler struct {
	config      *config.Config
	cacheDriver service.CacheInterface
	destination string // HOST_DESTINATION without the last slash
	proxy       *httputil.ReverseProxy
	flights     flights
}

// exchange is what the proxy has to know about one request.
type exchange struct {
	origin      string // scheme://host as the visitor sees it
	scheme      string // validated public scheme for the backend
	host        string // for the backend
	head        bool
	ifNoneMatch string
	started     time.Time

	key  *service.CacheKey // nil when the response must not be cached
	done func(cached bool) // releases the requests that wait for this one
}

type exchangeKey struct{}

// NewHttpHandler initializes a new HTTP handler with the given configuration and cache driver.
func NewHttpHandler(config *config.Config, cacheDriver service.CacheInterface) (*Handler, error) {
	h := &Handler{
		config:      config,
		cacheDriver: cacheDriver,
		destination: strings.TrimRight(config.HOST_DESTINATION, "/"),
	}
	remote, err := url.Parse(h.destination)
	if err != nil || remote.Host == "" {
		return nil, fmt.Errorf("HOST_DESTINATION %q is not a URL like http://app:3000", config.HOST_DESTINATION)
	}
	h.proxy = &httputil.ReverseProxy{
		Director:       func(r *http.Request) { h.direct(r, remote) },
		ModifyResponse: h.modifyResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var stopped *shape.Problem
			if errors.As(err, &stopped) { // the WAF ended the body and logged why
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, "Threat Detected")
				return
			}
			if !errors.Is(err, context.Canceled) {
				logger.Logger("backend failed", err, r.Method, r.URL.Path).Error()
			}
			w.WriteHeader(http.StatusBadGateway)
		},
		// One transport for all requests, so that connections are used again.
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 256,
			// Shorter than the 5 s of Apache and Node, so that they do not
			// close a connection at the moment it is used again.
			IdleConnTimeout: 4 * time.Second,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: config.IGNORE_SSL_VERIFY,
				MinVersion:         tls.VersionTLS10,
			},
		},
	}
	return h, nil
}

// ReverseProxy answers from the cache if it can, and otherwise from the
// backend.
func (h *Handler) ReverseProxy(c *gin.Context) {
	scheme := publicScheme(c)
	ex := &exchange{
		origin:      scheme + "://" + c.Request.Host,
		scheme:      scheme,
		host:        h.config.HOST,
		head:        c.Request.Method == http.MethodHead,
		ifNoneMatch: c.GetHeader("If-None-Match"),
		started:     time.Now(),
	}
	if ex.host == "" {
		ex.host = c.Request.Host
	}
	if h.config.USE_CACHE && mayUseCache(c.Request) {
		key := h.cacheKey(c)
		if h.serveFromCache(c, ex, key) {
			return
		}
		leader, wait, done := h.flights.join(key)
		if !leader {
			select {
			case <-wait:
			case <-c.Request.Context().Done():
				return
			}
			if h.serveFromCache(c, ex, key) {
				return
			}
			done = func(bool) {}
		}
		defer done(false)
		ex.key, ex.done = &key, done
	}
	h.proxy.ServeHTTP(c.Writer, c.Request.WithContext(context.WithValue(c.Request.Context(), exchangeKey{}, ex)))
	if d := time.Since(ex.started); d > 500*time.Millisecond {
		logger.Logger("Backend too slow: ", d.String(), c.Request.URL.Path).Warn()
	}
}

func (h *Handler) direct(r *http.Request, remote *url.URL) {
	ex := r.Context().Value(exchangeKey{}).(*exchange)
	r.Header = backendRequestHeaders(r.Header)
	r.Header.Set("X-Forwarded-Proto", ex.scheme)
	r.Header.Del("Accept-Encoding")
	r.Host = ex.host
	r.URL.Scheme = remote.Scheme
	r.URL.Host = remote.Host
	if remote.Path != "" {
		to := remote.JoinPath(r.URL.EscapedPath())
		r.URL.Path, r.URL.RawPath = to.Path, to.RawPath
	}
	if ex.head {
		r.Method = http.MethodGet // the ETag is made from the body
	}
}

func (h *Handler) modifyResponse(r *http.Response) error {
	ex := r.Request.Context().Value(exchangeKey{}).(*exchange)
	if ex.head {
		defer func(body io.Closer) {
			body.Close()
			r.Body, r.ContentLength = http.NoBody, 0
			r.Header.Del("Content-Length")
		}(r.Body)
	}
	if to := r.Header.Get("Location"); to == h.destination || strings.HasPrefix(to, h.destination+"/") {
		r.Header.Set("Location", ex.origin+to[len(h.destination):])
	}
	vary, store := h.cacheable(ex, r)
	if !store && ex.done != nil {
		ex.done(false)
	}
	if r.StatusCode != http.StatusOK {
		return nil
	}
	body, whole, err := readBody(r, store)
	if err != nil {
		return err
	}
	if h.config.ENABLE_GZIP {
		r.Header.Del("Accept-Encoding")
		r.Header.Del("Vary")
	}
	if !whole {
		return nil
	}
	etag := applyETag(r.Header, body)
	if store {
		// The body is stored as the backend sent it, because the links in it
		// depend on the host that each visitor asked for.
		h.store(*ex.key, vary, r.Header, body)
		ex.done(true)
		r.Header.Set("X-Cache", "MISS")
	}
	if etagMatches(ex.ifNoneMatch, etag) {
		r.StatusCode = http.StatusNotModified
		r.Body, r.ContentLength = http.NoBody, 0
		r.Header.Del("Content-Length")
		return nil
	}
	body = h.rewrite(body, ex)
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// rewrite replaces the address of the backend by the one the visitor uses.
func (h *Handler) rewrite(body []byte, ex *exchange) []byte {
	return bytes.ReplaceAll(body, []byte(h.destination), []byte(ex.origin))
}

// readBody reads the response when it has to be stored or changed. Everything
// else streams through: large downloads, and events that must arrive at once.
func readBody(r *http.Response, store bool) (body []byte, whole bool, err error) {
	kind, _, _ := strings.Cut(strings.ToLower(r.Header.Get("Content-Type")), ";")
	kind = strings.TrimSpace(kind)
	if kind == "text/event-stream" || strings.Contains(kind, "ndjson") {
		return nil, false, nil
	}
	text := kind == "" || strings.HasPrefix(kind, "text/")
	for _, s := range []string{"json", "javascript", "xml", "x-www-form-urlencoded"} {
		text = text || strings.Contains(kind, s)
	}
	limit := int64(maxBinary)
	if text {
		limit = maxText
	}
	if r.ContentLength > limit || r.ContentLength < 0 && !text && !store {
		return nil, false, nil
	}
	var b bytes.Buffer
	if r.ContentLength > 0 {
		b.Grow(int(r.ContentLength) + bytes.MinRead)
	}
	if _, err := io.Copy(&b, io.LimitReader(r.Body, limit+1)); err != nil {
		r.Body.Close()
		return nil, false, err
	}
	if int64(b.Len()) > limit {
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(&b, r.Body), r.Body}
		return nil, false, nil
	}
	r.Body.Close()
	return b.Bytes(), true, nil
}
