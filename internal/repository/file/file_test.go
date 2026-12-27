package file_cache

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExpiredItemDoesNotBlock(t *testing.T) {
	c := &FileCache{dir: t.TempDir()}
	c.Set("old", []byte("x"), -time.Second)
	c.Set("new", []byte("y"), time.Hour)
	done := make(chan bool)
	go func() {
		_, ok := c.Get("old") // used to wait for its own lock for ever
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Error("an expired item was returned")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Get never returned")
	}
	if v, ok := c.Get("new"); !ok || string(v) != "y" {
		t.Errorf("got %q, %v", v, ok)
	}
	if _, ok := c.Get("none"); ok {
		t.Error("found an item that was never set")
	}
}

func TestRemoveByPrefixAndCleanup(t *testing.T) {
	dir := t.TempDir()
	c := &FileCache{dir: dir}
	os.WriteFile(filepath.Join(dir, "a-note.txt"), nil, 0o600) // not ours
	c.Set("a-1", nil, time.Hour)
	c.Set("a-2", nil, time.Hour)
	c.Set("b-1", nil, time.Hour)
	c.RemoveByPrefix("a-")
	files, _ := os.ReadDir(dir)
	if len(files) != 2 || files[0].Name() != "a-note.txt" || files[1].Name() != "b-1.cache" {
		t.Errorf("left: %v", files)
	}
}
