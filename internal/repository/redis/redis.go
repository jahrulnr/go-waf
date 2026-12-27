package redis_cache

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jahrulnr/go-waf/internal/interface/repository"
	"github.com/jahrulnr/go-waf/pkg/logger"

	"github.com/redis/go-redis/v9"
)

const (
	getTimeout   = 2 * time.Second // a visitor waits for this
	setTimeout   = 3 * time.Second
	purgeTimeout = 30 * time.Second
	pause        = 3 * time.Second // between two tries while Redis does not answer
	quiet        = time.Minute     // between two log lines about refused commands
)

// TTLCache keeps items in Redis. The site works without it: when Redis does
// not answer, it is left alone for a moment, so that not every visitor waits
// for the timeout.
type TTLCache struct {
	client *redis.Client
	ctx    context.Context
	retry  atomic.Int64 // when to try again, 0 while Redis answers
	told   atomic.Int64 // the last log line about a refused command
}

// NewCache returns a cache on a Redis server.
func NewCache(ctx context.Context, redisClient *redis.Client) repository.CacheInterface {
	return &TTLCache{client: redisClient, ctx: ctx}
}

// ready says whether to ask Redis at all. While it is down one caller at a
// time gets to try.
func (c *TTLCache) ready() bool {
	at := c.retry.Load()
	if at == 0 {
		return true
	}
	now := time.Now().UnixNano()
	return now >= at && c.retry.CompareAndSwap(at, now+int64(pause))
}

// result notes whether Redis answered. A refused command (no memory left, wrong
// password) is an answer: it comes quickly and nobody waits for it.
func (c *TTLCache) result(err error) {
	var refused redis.Error
	switch {
	case err == nil || errors.Is(err, redis.Nil):
		if c.retry.Swap(0) != 0 {
			logger.Logger("Redis answers again, the cache is back").Info()
		}
	case errors.As(err, &refused):
		c.retry.Store(0)
		now := time.Now().UnixNano()
		if last := c.told.Load(); now-last > int64(quiet) && c.told.CompareAndSwap(last, now) {
			logger.Logger("Redis refuses a command, some pages are not cached", err).Error()
		}
	default:
		if c.retry.Swap(time.Now().Add(pause).UnixNano()) == 0 {
			logger.Logger("Redis does not answer, the site runs without a cache", err).Error()
		}
	}
}

// Set stores an item. Without a time to live it is not stored, because Redis
// would keep it for ever.
func (c *TTLCache) Set(key string, value []byte, ttl time.Duration) {
	if ttl <= 0 || !c.ready() {
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, setTimeout)
	defer cancel()
	c.result(c.client.Set(ctx, key, value, ttl).Err())
}

// Get returns an item.
func (c *TTLCache) Get(key string) ([]byte, bool) {
	if !c.ready() {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(c.ctx, getTimeout)
	defer cancel()
	value, err := c.client.Get(ctx, key).Bytes()
	c.result(err)
	return value, err == nil
}

// literal escapes the characters that have a meaning in a Redis pattern.
var literal = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`)

// RemoveByPrefix removes all items whose key starts with prefix. It always
// asks Redis, because the caller has to know whether old pages are gone.
func (c *TTLCache) RemoveByPrefix(prefix string) error {
	ctx, cancel := context.WithTimeout(c.ctx, purgeTimeout)
	defer cancel()
	var cursor uint64
	for {
		keys, next, err := c.client.Scan(ctx, cursor, literal.Replace(prefix)+"*", 500).Result()
		if err == nil && len(keys) > 0 {
			_, err = c.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
				for _, key := range keys {
					pipe.Del(ctx, key)
				}
				return nil
			})
		}
		c.result(err)
		if err != nil {
			return err
		}
		if cursor = next; cursor == 0 {
			return nil
		}
	}
}
