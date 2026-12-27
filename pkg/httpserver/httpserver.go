package httpserver

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jahrulnr/go-waf/config"
)

type HttpServer struct {
	config *config.Config
	server *http.Server
}

func NewHttpServer(conf *config.Config, handler http.Handler) *HttpServer {
	return &HttpServer{
		config: conf,
		server: &http.Server{
			Addr:    conf.ADDR,
			Handler: handler,
			// Bodies have no limit, since uploads and downloads can be long.
			ReadHeaderTimeout: 15 * time.Second,
			IdleTimeout:       2 * time.Minute,
		},
	}
}

// Run serves until ctx ends, and then lets the running requests finish.
func (h *HttpServer) Run(ctx context.Context) error {
	failed := make(chan error, 1)
	go func() {
		if h.config.USE_SSL {
			failed <- h.server.ListenAndServeTLS(h.config.SSL_CERT, h.config.SSL_KEY)
		} else {
			failed <- h.server.ListenAndServe()
		}
	}()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Docker kills a container 10 seconds after it asked it to stop.
	limit, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := h.server.Shutdown(limit); errors.Is(err, context.DeadlineExceeded) {
		return h.server.Close()
	} else {
		return err
	}
}
