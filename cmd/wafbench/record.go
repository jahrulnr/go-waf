package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
)

// cmdRecord is a reverse proxy that writes every request to a file. It keeps
// passwords and cookies, so only put it in front of a throwaway site.
func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:9101", "address")
	to := fs.String("to", "", "URL of the throwaway site")
	out := fs.String("out", "", "file, for example raw/raw-wpa.jsonl")
	fs.Parse(args)
	target, err := url.Parse(*to)
	if err != nil || target.Host == "" || *out == "" {
		return fmt.Errorf("record needs -to and -out")
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	var mu sync.Mutex
	proxy := httputil.NewSingleHostReverseProxy(target)
	direct := proxy.Director
	proxy.Director = func(r *http.Request) {
		host := r.Host
		direct(r)
		r.Host = host
		r.Header.Del("X-Forwarded-Proto") // or the site redirects to https
	}
	return http.ListenAndServe(*listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		e := map[string]any{"method": r.Method, "uri": r.RequestURI, "host": r.Host, "headers": r.Header.Clone(), "body": body}
		s := &statusWriter{ResponseWriter: w}
		proxy.ServeHTTP(s, r)
		e["status"] = s.code
		line, _ := json.Marshal(e)
		mu.Lock()
		f.Write(append(line, '\n'))
		mu.Unlock()
	}))
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}
