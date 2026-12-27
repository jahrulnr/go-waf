package redis_cache

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jahrulnr/go-waf/internal/testredis"
	"github.com/redis/go-redis/v9"
)

func TestRedisCache(t *testing.T) {
	testredis.Each(t, func(t *testing.T, s *testredis.Server) {
		ctx := context.Background()
		c := NewCache(ctx, s.Client)
		if _, ok := c.Get("a"); ok {
			t.Error("found something in an empty cache")
		}
		big := bytes.Repeat([]byte{0, 0xff, '\r', '\n'}, 4<<20) // 16 MB
		c.Set("a", big, time.Hour)
		c.Set("empty", nil, time.Hour)
		if v, ok := c.Get("a"); !ok || !bytes.Equal(v, big) {
			t.Errorf("a large value changed: %v, %d bytes", ok, len(v))
		}
		if v, ok := c.Get("empty"); !ok || len(v) != 0 {
			t.Errorf("empty value: %v %q", ok, v)
		}

		c.Set("short", []byte("x"), 300*time.Millisecond)
		c.Set("never", []byte("x"), 0) // Redis would keep it for ever
		c.Set("never", []byte("x"), -time.Second)
		if n := s.Client.Exists(ctx, "never").Val(); n != 0 {
			t.Error("stored without a time to live")
		}
		s.Pass(400 * time.Millisecond)
		if _, ok := c.Get("short"); ok {
			t.Error("an expired value came back")
		}

		// The signs of a Redis pattern are ordinary letters in a key.
		for _, k := range []string{"p[1]*x", "p[1]*y", "p1zzx", "p?[a-c]", `p\q`, "pa"} {
			c.Set(k, []byte("x"), time.Hour)
		}
		left := func(prefix string, want int64, keys ...string) {
			t.Helper()
			if err := c.RemoveByPrefix(prefix); err != nil {
				t.Error(err)
			}
			if n := s.Client.Exists(ctx, keys...).Val(); n != want {
				t.Errorf("after %q: %d of %v left, want %d", prefix, n, keys, want)
			}
		}
		left("p[1]*", 1, "p[1]*x", "p[1]*y", "p1zzx")
		left("p?", 3, "p?[a-c]", `p\q`, "pa", "p1zzx")
		left(`p\`, 2, `p\q`, "pa", "p1zzx")

		pipe := s.Client.Pipeline()
		for i := 0; i < 5000; i++ {
			pipe.Set(ctx, fmt.Sprintf("many-%d", i), "x", time.Hour)
		}
		pipe.Set(ctx, "someone-else", "x", 0)
		if _, err := pipe.Exec(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.RemoveByPrefix("many-"); err != nil {
			t.Error(err)
		}
		if keys := s.Client.Keys(ctx, "many-*").Val(); len(keys) != 0 || s.Client.Exists(ctx, "someone-else").Val() != 1 {
			t.Errorf("%d keys left", len(keys))
		}

		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				k := fmt.Sprint("c", i%5)
				c.Set(k, []byte(k), time.Hour)
				if v, ok := c.Get(k); ok && string(v) != k {
					t.Errorf("%s is %s", k, v)
				}
				c.RemoveByPrefix("c1")
			}()
		}
		wg.Wait()
	})
}

// A Redis that answers with an error is not a Redis that is down.
func TestRefusedCommands(t *testing.T) {
	testredis.Each(t, func(t *testing.T, s *testredis.Server) {
		ctx := context.Background()
		if !s.Real {
			t.Skip("miniredis has no memory limit")
		}
		c := NewCache(ctx, s.Client).(*TTLCache)
		c.Set("old", []byte("x"), time.Hour)
		s.Client.ConfigSet(ctx, "maxmemory-policy", "noeviction")
		s.Client.ConfigSet(ctx, "maxmemory", "1")
		c.Set("new", []byte("x"), time.Hour)
		if _, ok := c.Get("new"); ok {
			t.Error("stored without memory")
		}
		if _, ok := c.Get("old"); !ok || c.retry.Load() != 0 {
			t.Error("a full Redis still has the old pages")
		}
		s.Client.ConfigSet(ctx, "maxmemory", "0")
		s.Client.ConfigSet(ctx, "requirepass", "secret")
		other := redis.NewClient(&redis.Options{Addr: s.Addr, Password: "wrong"})
		defer other.Close()
		c = NewCache(ctx, other).(*TTLCache)
		start := time.Now()
		for i := 0; i < 20; i++ {
			if _, ok := c.Get("old"); ok {
				t.Error("read with a wrong password")
			}
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("a wrong password costs %v", d)
		}
		if c.RemoveByPrefix("o") == nil {
			t.Error("purged with a wrong password")
		}
	})
}

func TestOneCallerTriesWhileRedisHangs(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: testredis.Silent(t), ContextTimeoutEnabled: true})
	defer client.Close()
	c := NewCache(context.Background(), client).(*TTLCache)
	c.Get("a")
	at := c.retry.Load()
	if at == 0 || c.ready() {
		t.Fatal("still asking")
	}
	c.retry.Store(time.Now().Add(-time.Second).UnixNano())
	n := 0
	for i := 0; i < 100; i++ {
		if c.ready() {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d callers may try", n)
	}
}
