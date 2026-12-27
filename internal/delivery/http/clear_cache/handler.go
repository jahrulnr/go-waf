package http_clearcache_handler

import (
	"strings"

	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	service_allow_ip "github.com/jahrulnr/go-waf/internal/service/allow_ip"
	"github.com/jahrulnr/go-waf/pkg/logger"

	"github.com/gin-gonic/gin"
)

type Handler struct {
	config *config.Config

	cacheDriver service.CacheInterface
	ipService   service.AllowIPInterface
}

func NewHttpHandler(config *config.Config, cacheDriver service.CacheInterface) *Handler {
	httpHandler := &Handler{
		config:      config,
		cacheDriver: cacheDriver,
	}

	httpHandler.ipService = service_allow_ip.NewAllowIP(config)
	return httpHandler
}

func (h *Handler) isAllowed(c *gin.Context) bool {
	clientIp := c.ClientIP()

	return h.ipService.Check(clientIp)
}

func (h *Handler) Clear(c *gin.Context) {
	logger.Logger("[warn] IP ", c.ClientIP(), " trying to clear ", c.Request.URL.String()).Warn()
	if !h.isAllowed(c) {
		c.JSON(400, map[string]interface{}{
			"status": "Bad Request",
		})
		return
	}

	page := *c.Request.URL
	query := page.Query()
	prefix := strings.EqualFold(query.Get("is_prefix"), "true")
	if query.Has("is_prefix") {
		query.Del("is_prefix")
		page.RawQuery = query.Encode()
	}
	if err := h.cacheDriver.Purge(&page, prefix); err != nil {
		logger.Logger("the cache was not cleared", err).Error()
		c.JSON(503, map[string]interface{}{
			"status": "Cache not cleared",
		})
		return
	}

	c.JSON(200, map[string]interface{}{
		"status": "OK",
	})
}
