package app

import (
	"context"
	"os/signal"
	"syscall"
	"time"

	"github.com/jahrulnr/go-waf/config"
	delivery_http "github.com/jahrulnr/go-waf/internal/delivery/http"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	service_cache "github.com/jahrulnr/go-waf/internal/service/cache"
	service_waf "github.com/jahrulnr/go-waf/internal/service/waf"
	"github.com/jahrulnr/go-waf/pkg/httpserver"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

type App struct {
	config *config.Config
}

func NewApp(config *config.Config) *App {
	return &App{config: config}
}

// Start runs go-waf until it is asked to stop. It returns an error when it
// could not start.
func (a *App) Start() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return a.Run(ctx)
}

// Run runs go-waf until ctx ends.
func (a *App) Run(ctx context.Context) error {
	start := time.Now()
	var waf service.WAFInterface
	if a.config.USE_WAF {
		waf = service_waf.NewWAFService(a.config, a.config.WAF_CONFIG)
	}
	router, err := delivery_http.NewHttpRouter(a.config, service_cache.NewCacheService(a.config), waf).GetHandler()
	if err != nil {
		return err
	}

	logger.Logger("[Info] HttpServer listen and serve at " + a.config.ADDR).Info()
	err = httpserver.NewHttpServer(a.config, router).Run(ctx)
	logger.Logger(map[string]any{
		"message":       "App stopped",
		"stopped_after": time.Since(start).String(),
	}).Info()
	return err
}
