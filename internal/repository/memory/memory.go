package memory_cache

import (
	"container/list"
	"strings"
	"sync"
	"time"

	"github.com/jahrulnr/go-waf/internal/interface/repository"
)

type item struct {
	key    string
	value  []byte
	expiry time.Time
}

func (i *item) size() int64 { return int64(len(i.key)+len(i.value)) + 200 } // about 200 bytes to manage it

// TTLCache keeps items until they expire, or until the limit is reached and
// others were used more recently.
type TTLCache struct {
	mu    sync.Mutex
	items map[string]*list.Element
	order *list.List // most recently used first
	size  int64
	limit int64
}

// NewCache returns a cache that holds at most limit bytes.
func NewCache(limit int64) repository.CacheInterface {
	c := newCache(limit)
	go func() {
		for range time.Tick(time.Minute) {
			c.removeExpired()
		}
	}()
	return c
}

func newCache(limit int64) *TTLCache {
	return &TTLCache{items: map[string]*list.Element{}, order: list.New(), limit: limit}
}

func (c *TTLCache) remove(e *list.Element) {
	it := c.order.Remove(e).(*item)
	delete(c.items, it.key)
	c.size -= it.size()
}

func (c *TTLCache) removeExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for _, e := range c.items {
		if now.After(e.Value.(*item).expiry) {
			c.remove(e)
		}
	}
}

func (c *TTLCache) Set(key string, value []byte, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[key]; ok {
		c.remove(e)
	}
	it := &item{key: key, value: value, expiry: time.Now().Add(ttl)}
	if it.size() > c.limit {
		return
	}
	c.items[key] = c.order.PushFront(it)
	c.size += it.size()
	for c.size > c.limit {
		c.remove(c.order.Back())
	}
}

func (c *TTLCache) Get(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok {
		return nil, false
	}
	it := e.Value.(*item)
	if time.Now().After(it.expiry) {
		c.remove(e)
		return nil, false
	}
	c.order.MoveToFront(e)
	return it.value, true
}

func (c *TTLCache) RemoveByPrefix(prefix string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, e := range c.items {
		if strings.HasPrefix(key, prefix) {
			c.remove(e)
		}
	}
	return nil
}
