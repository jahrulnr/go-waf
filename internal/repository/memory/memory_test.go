package memory_cache

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// Run with -race. Get used to delete expired items under a read lock, which
// ends the whole program with "concurrent map writes".
func TestConcurrentUseWithExpiredItems(t *testing.T) {
	c := newCache(1 << 20)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 500 {
				key := fmt.Sprint(j % 20)
				c.Set(key, []byte("x"), time.Duration(i%2)*time.Microsecond)
				c.Get(key)
				if j%100 == 0 {
					c.RemoveByPrefix("1")
					c.removeExpired()
				}
			}
		}()
	}
	wg.Wait()
}

func TestLimitDropsWhatWasUsedLeastRecently(t *testing.T) {
	c := newCache(5 * 1300)
	for i := range 5 {
		c.Set(fmt.Sprint(i), make([]byte, 1000), time.Hour)
	}
	c.Get("0")
	c.Set("large", make([]byte, 3000), time.Hour) // needs the room of more than one item
	if c.size > c.limit {
		t.Fatalf("holds %d bytes, the limit is %d", c.size, c.limit)
	}
	if _, ok := c.Get("0"); !ok {
		t.Error("the item that was just used is gone")
	}
	if _, ok := c.Get("1"); ok {
		t.Error("the oldest item is still there")
	}
	if _, ok := c.Get("large"); !ok {
		t.Error("the new item is missing")
	}
	c.Set("huge", make([]byte, 10000), time.Hour)
	if _, ok := c.Get("large"); !ok {
		t.Error("an item that can never fit emptied the cache")
	}
	c.RemoveByPrefix("")
	if c.size != 0 || c.order.Len() != 0 {
		t.Errorf("empty cache counts %d bytes and %d items", c.size, c.order.Len())
	}
}
