package delivery_http

import (
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/clientip"
	http_clearcache_handler "github.com/jahrulnr/go-waf/internal/delivery/http/clear_cache"
	http_reverseproxy_handler "github.com/jahrulnr/go-waf/internal/delivery/http/reverse_proxy"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	"github.com/jahrulnr/go-waf/internal/middleware/device"
	"github.com/jahrulnr/go-waf/internal/middleware/ratelimit"
	"github.com/jahrulnr/go-waf/internal/middleware/waf"
	"github.com/jahrulnr/go-waf/pkg/logger"
	"github.com/nanmu42/gzip"

	"github.com/gin-gonic/gin"
)

type Router struct {
	config  *config.Config
	handler *gin.Engine
	waf     service.WAFInterface

	rateLimiter  *ratelimit.RateLimit
	cacheHandler service.CacheInterface
}

// NewHttpRouter returns the router. The WAF is nil when it is switched off.
func NewHttpRouter(config *config.Config, cacheHandler service.CacheInterface, waf service.WAFInterface) *Router {
	return &Router{
		config: config,
		waf:    waf,

		handler:      gin.Default(),
		rateLimiter:  ratelimit.NewRateLimit(config),
		cacheHandler: cacheHandler,
	}
}

func (h *Router) setRouter() error {
	if err := h.trustProxies(); err != nil {
		return err
	}
	// Gin would add its own text to an empty 404 of the backend. This runs
	// first, so that it comes last: gzip still changes the headers.
	h.handler.Use(func(c *gin.Context) {
		c.Next()
		c.Writer.WriteHeaderNow()
	})
	var middlewareList []gin.HandlerFunc

	if h.waf != nil {
		middlewareList = append(middlewareList, waf.NewWAFMiddleware(h.waf))
	}

	// ratelimiter
	if h.config.USE_RATELIMIT {
		if h.config.CACHE_DRIVER == "redis" {
			h.rateLimiter.Driver("redis")
		} else {
			h.rateLimiter.Driver("memory")
		}
		middlewareList = append(middlewareList, h.rateLimiter.RateLimit())
	}

	// gzip compress
	if h.config.ENABLE_GZIP {
		compress := gzip.NewHandler(gzip.Config{
			CompressionLevel: h.config.GZIP_COMPRESSION_LEVEL,
			MinContentLength: max(h.config.GZIP_MIN_CONTENT_LENGTH, 1),
			RequestFilter: []gzip.RequestFilter{
				gzip.NewCommonRequestFilter(),
				gzip.DefaultExtensionFilter(),
			},
			ResponseHeaderFilter: []gzip.ResponseHeaderFilter{
				gzip.NewSkipCompressedFilter(),
				gzip.DefaultContentTypeFilter(),
				knownLength{},
			},
		})
		middlewareList = append(middlewareList, func(c *gin.Context) {
			if strings.Contains(c.Request.Header.Get("Accept-Encoding"), "gzip") {
				compress.Gin(c)
			}
		})
	}

	if h.config.DETECT_DEVICE {
		deviceHandler := device.NewCheckDevice(h.config)
		middlewareList = append(middlewareList, deviceHandler.SendHeader())
	}
	h.handler.Use(middlewareList...)

	proxyHandler, err := http_reverseproxy_handler.NewHttpHandler(h.config, h.cacheHandler)
	if err != nil {
		return err
	}
	clearCacheHandler := http_clearcache_handler.NewHttpHandler(h.config, h.cacheHandler)

	// There are no routes, so this gets every path and every method, also the
	// ones that Gin does not know, like PROPFIND.
	h.handler.NoRoute(func(ctx *gin.Context) {
		if ctx.Request.URL.Path == "/ping" {
			ctx.String(200, "PONG")
		} else if h.config.USE_CACHE &&
			strings.EqualFold(ctx.Request.Method, h.config.CACHE_REMOVE_METHOD) {
			clearCacheHandler.Clear(ctx)
		} else {
			proxyHandler.ReverseProxy(ctx)
		}
	})
	return nil
}

// knownLength leaves responses alone that stream through. They are flushed after
// every part, which the gzip package does not survive.
type knownLength struct{}

func (knownLength) ShouldCompress(h http.Header) bool { return h.Get("Content-Length") != "" }

// trustProxies says whose X-Forwarded-For is believed.
func (h *Router) trustProxies() error {
	clients, err := clientip.New(h.config.TRUSTED_PROXIES, h.config.CLOUDFLARE_DETECT, func(message string, detail any) {
		logger.Logger(message, detail).Warn()
	})
	if err != nil {
		return fmt.Errorf("TRUSTED_PROXIES: %w", err)
	}
	// Everything that asks Gin for the client gets the answer found here.
	h.handler.TrustedPlatform = clientip.Header
	var once sync.Once
	h.handler.Use(func(c *gin.Context) {
		// Only the immediate trusted proxy may describe the public scheme.
		if !clients.TrustedPeer(c.Request) || len(c.Request.Header.Values("X-Forwarded-Proto")) != 1 {
			c.Request.Header.Del("X-Forwarded-Proto")
		}
		c.Request.Header.Set(clientip.Header, clients.Client(c.Request).String())
		if clients.Ignored(c.Request) {
			once.Do(func() {
				logger.Logger("X-Forwarded-For is ignored, because its sender is not in TRUSTED_PROXIES. If this is your proxy or CDN, add it.",
					c.RemoteIP()).Warn()
			})
		}
	})
	return nil
}

// GetHandler returns the handler, or an error in the configuration.
func (h *Router) GetHandler() (*gin.Engine, error) {
	if err := h.setRouter(); err != nil {
		return nil, err
	}
	return h.handler, nil
}
