package service_waf

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilyakaznacheev/cleanenv"
	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

const shippedKeywords = "../../../config/keywords.yml"

// start returns a function that sends a GET request through the WAF.
func start(t *testing.T, keywords string, change func(*config.Config)) func(target string) *service.Response {
	t.Helper()
	c := &config.Config{}
	if err := cleanenv.ReadEnv(c); err != nil { // the defaults
		t.Fatal(err)
	}
	c.WAF_LEARN_FILE = filepath.Join(t.TempDir(), "learn.json")
	if change != nil {
		change(c)
	}
	s := NewWAFService(c, keywords)
	t.Cleanup(s.Close)
	return func(target string) *service.Response {
		r := httptest.NewRequest("GET", target, nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
		return s.Inspect(r, nil, "198.51.100.7")
	}
}

// Someone who upgrades keeps the keywords.yml of the old version.
func TestOldKeywordsFileKeepsWorking(t *testing.T) {
	old := filepath.Join(t.TempDir(), "keywords.yml")
	os.WriteFile(old, []byte("command_injection: [\"&&\", \"|\", \"cmd\", \"my-own-word\"]\npath_traversal: [\"../\", \"..\\\\\"]\nsensitive_paths: [\"/.env\", \"/private/\"]\nknown_webshells: [\"/x1.php\"]\nscanner_user_agents: [\"badbot\"]\n"), 0o600)
	ask := start(t, old, nil)
	for _, u := range []string{"/?q=my-own-word", "/private/a", "/x1.php", "/.env", "/?f=" + url.QueryEscape("../../../etc/passwd")} {
		if res := ask(u); res == nil || res.StatusCode != http.StatusForbidden || !strings.HasPrefix(string(res.Body), "Threat Detected") {
			t.Errorf("%s: %+v", u, res)
		}
	}
	for _, u := range []string{"/", "/?q=cmd", "/?q=" + url.QueryEscape("salt && pepper | more")} {
		if res := ask(u); res != nil {
			t.Errorf("%s was stopped", u)
		}
	}
}

func TestLegacyEngineIsUnchanged(t *testing.T) {
	ask := start(t, shippedKeywords, func(c *config.Config) { c.WAF_ENGINE = "legacy" })
	if ask("/?q=cmd") == nil || ask("/.env") == nil || ask("/about") != nil {
		t.Error("the legacy engine decides differently")
	}
}

func TestDetectModeOnlyLogs(t *testing.T) {
	var out bytes.Buffer
	logger.SetOutput(&out)
	logger.SetLevel("warn")
	ask := start(t, shippedKeywords, func(c *config.Config) { c.WAF_MODE = "detect" })
	if res := ask("/?email=jane@corp.example&q=" + url.QueryEscape("<script>alert('jane')</script>")); res != nil {
		t.Errorf("stopped: %+v", res)
	}
	if s := out.String(); !strings.Contains(s, "WAF would block") || strings.Contains(s, "jane") {
		t.Errorf("log: %s", s)
	}
}

func TestSoftBlockNamesAReference(t *testing.T) {
	ask := start(t, shippedKeywords, nil)
	if res := ask("/.env"); res == nil || strings.Contains(string(res.Body), "Ref") {
		t.Errorf("a probe gets a reference: %+v", res)
	}
}
