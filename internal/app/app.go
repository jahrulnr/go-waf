package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/jahrulnr/go-waf/config"
	delivery_http "github.com/jahrulnr/go-waf/internal/delivery/http"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	service_cache "github.com/jahrulnr/go-waf/internal/service/cache"
	service_waf "github.com/jahrulnr/go-waf/internal/service/waf"
	"github.com/jahrulnr/go-waf/internal/waf/admin"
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
		defer waf.Close()
		closeAdmin, err := a.serveAdmin(waf)
		if err != nil {
			return err
		}
		defer closeAdmin()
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

// serveAdmin opens the socket for "go-waf waf" and, when it is configured,
// the network address of the dashboard.
func (a *App) serveAdmin(waf service.WAFInterface) (closeAll func(), err error) {
	var listeners []net.Listener
	closeAll = func() {
		for _, l := range listeners {
			l.Close()
		}
	}
	serve := func(l net.Listener, token string) {
		listeners = append(listeners, l)
		go func() {
			if err := admin.Serve(l, waf.Admin(token)); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
				logger.Logger("WAF dashboard stopped", err).Error()
			}
		}()
	}
	if name := a.config.WAF_ADMIN_SOCKET; name != "" {
		// Without the socket only the command line is missing, so the site
		// stays up.
		if l, err := admin.ListenSocket(name); err != nil {
			logger.Logger("the command go-waf waf will not work", err).Warn()
		} else {
			serve(l, "")
		}
	}
	if addr := a.config.WAF_ADMIN_ADDR; addr != "" {
		l, err := admin.ListenTCP(addr, a.config.WAF_ADMIN_TOKEN)
		if err != nil {
			closeAll()
			return nil, err
		}
		serve(l, a.config.WAF_ADMIN_TOKEN)
		logger.Logger("WAF dashboard at http://" + l.Addr().String()).Info()
	}
	return closeAll, nil
}
