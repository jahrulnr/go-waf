// Package testredis starts a Redis for tests: always miniredis, which runs
// inside the test, and also a real redis-server when there is one.
package testredis

import (
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// Server is a running Redis.
type Server struct {
	Addr    string
	Client  *redis.Client
	Pass    func(time.Duration) // lets time go by
	Stop    func()
	Restart func()
	Real    bool
}

// Each runs a test against every Redis there is.
func Each(t *testing.T, test func(*testing.T, *Server)) {
	t.Run("miniredis", func(t *testing.T) {
		m := miniredis.RunT(t)
		s := &Server{Addr: m.Addr(), Pass: m.FastForward, Stop: m.Close, Restart: func() {
			if err := m.Restart(); err != nil {
				t.Fatal(err)
			}
		}}
		connect(t, s)
		test(t, s)
	})
	t.Run("redis-server", func(t *testing.T) {
		program, err := exec.LookPath("redis-server")
		if err != nil {
			t.Skip("redis-server is not installed")
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		_, port, _ := net.SplitHostPort(addr)
		dir := t.TempDir()
		var cmd *exec.Cmd
		s := &Server{Addr: addr, Real: true, Pass: time.Sleep}
		s.Restart = func() {
			cmd = exec.Command(program, "--port", port, "--bind", "127.0.0.1", "--dir", dir, "--save", "", "--appendonly", "no")
			if os.Getenv("REDIS_LOG") != "" {
				cmd.Stdout = os.Stderr
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if c, err := net.Dial("tcp", addr); err == nil {
					c.Close()
					return
				}
				if time.Now().After(end) {
					t.Fatal("redis-server did not start")
				}
			}
		}
		s.Stop = func() {
			if cmd != nil {
				cmd.Process.Kill()
				cmd.Wait()
				cmd = nil
			}
		}
		s.Restart()
		t.Cleanup(s.Stop)
		connect(t, s)
		test(t, s)
	})
}

func connect(t *testing.T, s *Server) {
	s.Client = redis.NewClient(&redis.Options{Addr: s.Addr})
	t.Cleanup(func() { s.Client.Close() })
}

// Silent returns the address of a server that takes connections and never
// answers, like a Redis that hangs.
func Silent(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return l.Addr().String()
}
