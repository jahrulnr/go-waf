package repository

import "time"

// CacheInterface is a store for cached responses. All methods can be called
// at the same time.
type CacheInterface interface {
	Set(key string, value []byte, ttl time.Duration)
	Get(key string) ([]byte, bool)
	RemoveByPrefix(prefix string)
}
