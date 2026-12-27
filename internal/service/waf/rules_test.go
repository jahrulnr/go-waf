package service_waf

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jahrulnr/go-waf/config"
)

func TestOwnRulesAndReload(t *testing.T) {
	defer func(d time.Duration) { reloadEvery = d }(reloadEvery)
	reloadEvery = 10 * time.Millisecond
	file := filepath.Join(t.TempDir(), "keywords.yml")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("sensitive_paths: [\"/.env\"]\n")
	ask := start(t, file, func(c *config.Config) { c.WAF_LEARN = "off" })
	if ask("/core/install.php") != nil || ask("/.env") == nil {
		t.Fatal("wrong start")
	}
	until := func(target string, stopped bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); (ask(target) != nil) != stopped; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: stopped should be %v", target, stopped)
			}
		}
	}
	write(`sensitive_paths: ["/.env"]
rules:
  - id: installer
    path: /core/install.php
  - id: api
    path: /wp-json/shop/*
    param: sort_key
    match: "[^a-z0-9_]"
`)
	until("/core/install.php", true)
	for _, u := range []string{"//core/Install.php?x=1", "/wp-json/shop/v1/list?sort_key=a%2Bb", "/index.php/wp-json/shop/v1/list?sort_key=a%2Bb",
		"/?rest_route=/shop/v1/list&sort_key=a%2Bb", "/.env"} {
		if ask(u) == nil {
			t.Errorf("%s passed", u)
		}
	}
	for _, u := range []string{"/core/install", "/wp-json/shop/v1/list?sort_key=price_1", "/wp-json/shop/v1/list?other=a%2Bb", "/other?sort_key=a%2Bb"} {
		if ask(u) != nil {
			t.Errorf("%s was stopped", u)
		}
	}
	// Mistakes and an empty file change nothing.
	for _, bad := range []string{"rules: [{id: x, path: /*}]\n", "rules: [{id: x, path: /a, match: \"(\"}]\n", "rules: [", "", "rules: [{path: /a}]\n"} {
		write(bad)
		time.Sleep(40 * time.Millisecond)
		if ask("/core/install.php") == nil || ask("/a") != nil {
			t.Fatalf("%q was taken over", bad)
		}
	}
	write("sensitive_paths: [\"/.env\"]\n")
	until("/core/install.php", false)

	// A faulty rule at the start must not keep the site down.
	write("sensitive_paths: [\"/.env\"]\nrules: [{id: x, path: /a, match: \"(\"}, {id: y, path: /b}]\n")
	ask = start(t, file, nil)
	if ask("/a") != nil || ask("/b") == nil {
		t.Error("the good rule must work, the faulty one not")
	}
}

func BenchmarkInspect(b *testing.B) {
	c := &config.Config{WAF_ENGINE: "score", WAF_SCORE_THRESHOLD: 5, WAF_LEARN: "off"}
	s := NewWAFService(c, shippedKeywords)
	defer s.Close()
	r := httptest.NewRequest("GET", "/shop/?orderby=price&paged=2", nil)
	for i := 0; i < b.N; i++ {
		s.Inspect(r, nil, "198.51.100.7")
	}
}
