package http_reverseproxy_handler

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/internal/clientip"
)

// publicScheme is the scheme that the visitor uses. It ends up in pages, so
// nothing else that a client writes in the header is taken over.
func publicScheme(c *gin.Context) string {
	switch proto := strings.ToLower(strings.TrimSpace(c.GetHeader("X-Forwarded-Proto"))); proto {
	case "http", "https":
		return proto
	}
	if c.Request.TLS != nil {
		return "https"
	}
	return "http"
}

func backendRequestHeaders(from http.Header) http.Header {
	headers := from.Clone()
	headers.Del("X-Forwarded-Proto")
	headers.Del("X-Forwarded-Port")
	headers.Del("Forwarded")
	headers.Del(clientip.Header)
	return headers
}
