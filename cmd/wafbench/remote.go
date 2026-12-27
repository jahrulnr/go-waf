package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"
)

type wire struct {
	net.Conn
	r *bufio.Reader
}

// remote sends the exact bytes of each request to a running WAF, without the
// clean-up that an HTTP client library would do. Connections are reused, so a
// long run does not use up the ports of either side.
func remote(addr string) target {
	pool := make(chan *wire, 64)
	once := func(c *Case, w *wire) (verdict, error) {
		w.SetDeadline(time.Now().Add(20 * time.Second))
		go w.Write(c.raw())
		resp, err := http.ReadResponse(w.r, &http.Request{Method: c.Method})
		if err != nil {
			w.Close()
			return rejected, err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		v := passed
		switch resp.StatusCode {
		case http.StatusForbidden, http.StatusNotAcceptable:
			v = blocked
		case http.StatusBadRequest, http.StatusRequestURITooLong, http.StatusRequestHeaderFieldsTooLarge:
			v = rejected
		}
		if resp.Close || err != nil || v == rejected {
			w.Close()
			return v, nil
		}
		select {
		case pool <- w:
		default:
			w.Close()
		}
		return v, nil
	}
	return func(c *Case) (verdict, error) {
		select {
		case w := <-pool:
			if v, err := once(c, w); err == nil {
				return v, nil
			}
		default:
		}
		// A server that hangs up without an answer three times in a row
		// refuses the request; anything less is a network hiccup.
		for try := 0; ; try++ {
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				return passed, err
			}
			v, err := once(c, &wire{conn, bufio.NewReader(conn)})
			if err == nil || try == 2 {
				return v, nil
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}
