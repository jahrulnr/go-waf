package waf

import (
	"bytes"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/internal/interface/service"
)

func NewWAFMiddleware(wafService service.WAFInterface) gin.HandlerFunc {
	return func(c *gin.Context) {
		body := peekBody(c.Request, wafService.BodyLimit())
		if response := wafService.Inspect(c.Request, body, c.ClientIP()); response != nil {
			c.String(response.StatusCode, string(response.Body))
			c.Abort()
			return
		}

		c.Next()
	}
}

// peekBody reads the start of the body and puts it back in front of the rest,
// so a large upload streams through instead of filling the memory.
func peekBody(r *http.Request, limit int64) []byte {
	if limit <= 0 || r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	var head bytes.Buffer
	if n := r.ContentLength; n > 0 {
		head.Grow(int(min(n, limit, 1<<20)) + bytes.MinRead)
	}
	// A read error is not lost: the proxy meets it again on the rest.
	io.Copy(&head, io.LimitReader(r.Body, limit))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head.Bytes()), r.Body), r.Body}
	return head.Bytes()
}
