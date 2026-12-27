package detect

import (
	"hash/maphash"
	"sync"
)

// cache remembers the results of recent header and cookie values. It is
// bounded: a full shard starts over.
type cache struct {
	seed   maphash.Seed
	shards [16]struct {
		sync.RWMutex
		m map[uint64]cached
	}
}

type cached struct {
	name, value string
	res         Result
}

const shardSize = 512

var recent = &cache{seed: maphash.MakeSeed()}

func (c *cache) key(f *Field) uint64 {
	return maphash.String(c.seed, f.Value) ^ maphash.String(c.seed, f.Name)<<1
}

func (c *cache) get(f *Field) (Result, bool) {
	k := c.key(f)
	s := &c.shards[k%16]
	s.RLock()
	e, ok := s.m[k]
	s.RUnlock()
	if !ok || e.value != f.Value || e.name != f.Name {
		return Result{}, false
	}
	return e.res, true
}

func (c *cache) put(f *Field, r Result) {
	k := c.key(f)
	s := &c.shards[k%16]
	s.Lock()
	if s.m == nil || len(s.m) >= shardSize {
		s.m = make(map[uint64]cached, shardSize)
	}
	s.m[k] = cached{f.Name, f.Value, r}
	s.Unlock()
}
