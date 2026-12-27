package service_cache

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/repository"
	service "github.com/jahrulnr/go-waf/internal/interface/service"
	file_cache "github.com/jahrulnr/go-waf/internal/repository/file"
	memory_cache "github.com/jahrulnr/go-waf/internal/repository/memory"
	redis_cache "github.com/jahrulnr/go-waf/internal/repository/redis"
	"github.com/jahrulnr/go-waf/pkg/logger"

	"github.com/redis/go-redis/v9"
)

type CacheService struct {
	driver repository.CacheInterface
}

// NewCacheService initializes a new CacheService based on the provided configuration.
func NewCacheService(config *config.Config) service.CacheInterface {
	var driver repository.CacheInterface

	switch config.CACHE_DRIVER {
	case "redis":
		options := &redis.Options{
			Addr:         config.REDIS_ADDR,
			Username:     config.REDIS_USER,
			Password:     config.REDIS_PASS,
			DB:           config.REDIS_DB, // use default DB
			PoolSize:     50,
			DialTimeout:  2 * time.Second,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			MaxRetries:   1, // for a connection that broke while nobody used it
			// The driver sets how long a visitor may wait, all tries together.
			ContextTimeoutEnabled: true,
		}
		if config.REDIS_SSL {
			options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		driver = redis_cache.NewCache(context.Background(), redis.NewClient(options))
	case "file":
		cachePath := "cache/"
		if err := os.MkdirAll(cachePath, 0755); err != nil {
			logger.Logger("[Fatal] Create cache path error.", err).Fatal()
		}
		driver = file_cache.NewFileCache(cachePath)
	default:
		driver = memory_cache.NewCache(int64(max(config.CACHE_MAX_MB, 1)) << 20)
	}

	return &CacheService{driver: driver}
}

const (
	version = "gowaf2-"
	maxKey  = 120 // file names cannot be longer than 255 bytes
)

// pageKey is the part of the key that all hosts share. Every byte is written
// so that two pages never get the same key, and so that a longer path starts
// with the key of a shorter one.
func pageKey(device, path, query string, whole bool) string {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
	page := path
	if query != "" {
		page += "?" + query
	}
	var b strings.Builder
	for i := 0; i < len(page); i++ {
		if strings.IndexByte(plain, page[i]) >= 0 {
			b.WriteByte(page[i])
		} else {
			b.WriteByte('%')
			b.WriteString(hex.EncodeToString([]byte{page[i]}))
		}
	}
	key := b.String()
	if len(key) > maxKey {
		key = key[:maxKey]
		if whole {
			key += "~" + digest(page)
		}
	}
	return version + device + "-" + key
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:16])
}

func fullKey(k service.CacheKey) string {
	return pageKey(k.Device, k.Path, k.Query, true) + "@" + digest(k.Host)
}

// Set stores a value in the cache with a specified duration.
func (s *CacheService) Set(key service.CacheKey, value []byte, duration time.Duration) {
	s.driver.Set(fullKey(key), value, duration)
}

// Get retrieves a value from the cache.
func (s *CacheService) Get(key service.CacheKey) ([]byte, bool) {
	return s.driver.Get(fullKey(key))
}

// Purge removes a page, or all pages whose path starts like it, for every
// device and host.
func (s *CacheService) Purge(u *url.URL, prefix bool) error {
	k := service.NewCacheKey(u, "", "")
	for _, device := range []string{"", "mobile", "desktop"} {
		start := pageKey(device, k.Path, k.Query, !prefix)
		if !prefix {
			start += "@"
		}
		if err := s.driver.RemoveByPrefix(start); err != nil {
			return err
		}
	}
	return nil
}
