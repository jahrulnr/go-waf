package logger

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

type safeBuffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

func TestConcurrentMessagesAreNotMixedOrLost(t *testing.T) {
	var out safeBuffer
	SetOutput(&out)
	SetLevel(INFO)
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			Logger(fmt.Sprintf("message-%d.", i)).Info()
			Logger("hidden").Debug()
		}()
	}
	wg.Wait()
	for i := range 200 {
		if n := strings.Count(out.String(), fmt.Sprintf("message-%d.", i)); n != 1 {
			t.Fatalf("message %d was written %d times", i, n)
		}
	}
	if strings.Contains(out.String(), "hidden") {
		t.Fatal("a debug message was written at level info")
	}
}

func TestErrorsKeepTheirText(t *testing.T) {
	var out safeBuffer
	SetOutput(&out)
	SetLevel(INFO)
	Logger("failed", errors.New("disk is full")).Error()
	Logger(map[string]any{"causer": errors.New("port is taken")}).Error()
	for _, want := range []string{"disk is full", "port is taken"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("%q is missing in %s", want, out.String())
		}
	}
}
