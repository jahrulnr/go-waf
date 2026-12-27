package device

import (
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jahrulnr/go-waf/config"
)

func TestDeviceIsNeverTheClientsOwnHeader(t *testing.T) {
	if err := os.Chdir("../../.."); err != nil { // the detector reads config/devices
		t.Fatal(err)
	}
	h := NewCheckDevice(&config.Config{}).SendHeader()
	for ua, want := range map[string]string{
		"": "desktop",
		"Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0":                                                                  "desktop",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1": "mobile",
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "/", nil)
		c.Request.Header.Set("User-Agent", ua)
		c.Request.Header.Set("X-Device", "other")
		h(c)
		if got := c.Request.Header.Values("X-Device"); len(got) != 1 || got[0] != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
}
