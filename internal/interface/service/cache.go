package service

import (
	"net/url"
	"time"
)

// CacheKey says which response is meant.
type CacheKey struct {
	Path   string // escaped, as the client sent it
	Query  string // sorted
	Device string // "mobile", "desktop" or "" when they share the cache
	Host   string // only when go-waf serves more than one host
}

// NewCacheKey returns the key of a request URL.
func NewCacheKey(u *url.URL, device, host string) CacheKey {
	k := CacheKey{Path: u.EscapedPath(), Query: u.RawQuery, Device: device, Host: host}
	// A query that Go cannot parse is kept as it is: dropping the bad part
	// would give it the key of another page.
	if q, err := url.ParseQuery(u.RawQuery); err == nil {
		k.Query = q.Encode()
	}
	return k
}

type CacheInterface interface {
	Set(CacheKey, []byte, time.Duration)
	Get(CacheKey) ([]byte, bool)
	// Purge removes a page for all devices and hosts, or with prefix every
	// page whose path starts like it. After an error some may still be there.
	Purge(u *url.URL, prefix bool) error
}
