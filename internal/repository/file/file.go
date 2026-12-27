package file_cache

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jahrulnr/go-waf/internal/interface/repository"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

const suffix = ".cache"

// FileCache keeps each item in a file. The file's modification time is the
// moment it expires, so that cleaning up does not have to read the files.
type FileCache struct {
	dir string
}

// NewFileCache returns a cache in the given directory.
func NewFileCache(dir string) repository.CacheInterface {
	c := &FileCache{dir: dir}
	go func() {
		for {
			c.removeIf(func(name string, info fs.FileInfo) bool { return time.Now().After(info.ModTime()) })
			time.Sleep(time.Minute)
		}
	}()
	return c
}

func (c *FileCache) removeIf(match func(name string, info fs.FileInfo) bool) (failed error) {
	files, err := os.ReadDir(c.dir)
	if err != nil {
		logger.Logger("cannot read the cache directory", err).Warn()
		return err
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), suffix) {
			continue
		}
		info, err := f.Info()
		if err == nil && match(f.Name(), info) {
			err = os.Remove(filepath.Join(c.dir, f.Name()))
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			logger.Logger("cannot remove a cache file", err).Warn()
			failed = err
		}
	}
	return failed
}

// Set writes a new file and then renames it, so a reader never sees half a
// response.
func (c *FileCache) Set(key string, value []byte, ttl time.Duration) {
	expires := time.Now().Add(ttl)
	f, err := os.CreateTemp(c.dir, "new-*"+suffix)
	if err == nil {
		_, err = f.Write(value)
		if err = errors.Join(err, f.Close()); err == nil {
			err = os.Chtimes(f.Name(), expires, expires)
		}
		if err == nil {
			err = os.Rename(f.Name(), filepath.Join(c.dir, key+suffix))
		}
		if err != nil {
			os.Remove(f.Name())
		}
	}
	if err != nil {
		logger.Logger("cannot write a cache file", err).Warn()
	}
}

func (c *FileCache) Get(key string) ([]byte, bool) {
	f, err := os.Open(filepath.Join(c.dir, key+suffix))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			logger.Logger("cannot read a cache file", err).Warn()
		}
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || time.Now().After(info.ModTime()) {
		return nil, false
	}
	value, err := io.ReadAll(f)
	if err != nil {
		logger.Logger("cannot read a cache file", err).Warn()
		return nil, false
	}
	return value, true
}

func (c *FileCache) RemoveByPrefix(prefix string) error {
	return c.removeIf(func(name string, _ fs.FileInfo) bool { return strings.HasPrefix(name, prefix) })
}
