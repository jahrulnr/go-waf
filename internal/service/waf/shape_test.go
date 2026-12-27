package service_waf

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jahrulnr/go-waf/config"
)

const partType = "multipart/form-data; boundary=x"

func part(name, value string) string {
	return "--x\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
}

func upload(body string) *http.Request {
	r := httptest.NewRequest("POST", "http://a.example/upload", strings.NewReader(body))
	r.Header.Set("Content-Type", partType)
	return r
}

func TestPHPIsProtectedWithoutReadingValues(t *testing.T) {
	conf := &config.Config{WAF_ENGINE: "score", WAF_SCORE_THRESHOLD: 5, WAF_LEARN: "off", WAF_PROTECT_PHP: true, WAF_BODY_LIMIT: 4096}
	s := NewWAFService(conf, "../../../config/keywords.yml").(*WAFService)
	bad := part("PHP_SESSION_UPLOAD_PROGRESS", "1") + "--x--\r\n"
	if s.Inspect(upload(bad), []byte(bad), "1.2.3.4") == nil {
		t.Error("the name must be enough")
	}
	value := part("note", "' union select 1,2 from users -- ") + "--x--\r\n"
	if s.Inspect(upload(value), []byte(value), "1.2.3.4") != nil {
		t.Error("WAF_PROTECT_BODY is off, so values are not read")
	}
	// The name comes after the part that was inspected at once.
	late := part("a", strings.Repeat("a", 8000)) + bad
	r := upload(late)
	if s.Inspect(r, []byte(late[:4096]), "1.2.3.4") != nil {
		t.Fatal("stopped too early")
	}
	if _, err := io.ReadAll(r.Body); err == nil || !strings.Contains(err.Error(), "php-upload-progress") {
		t.Errorf("the rest of the body went through: %v", err)
	}
	fine := part("a", strings.Repeat("a", 8000)) + part("b", "1") + "--x--\r\n"
	r = upload(fine)
	s.Inspect(r, []byte(fine[:4096]), "1.2.3.4")
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != fine {
		t.Errorf("an ordinary upload changed: %d of %d bytes, %v", len(b), len(fine), err)
	}
	conf.WAF_MODE = "detect"
	s = NewWAFService(conf, "../../../config/keywords.yml").(*WAFService)
	r = upload(late)
	s.Inspect(r, []byte(late[:4096]), "1.2.3.4")
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != late {
		t.Errorf("detect mode only logs: %v", err)
	}
	conf.WAF_MODE, conf.WAF_PROTECT_PHP = "", false
	s = NewWAFService(conf, "../../../config/keywords.yml").(*WAFService)
	if s.BodyLimit() != 0 || s.Inspect(upload(bad), nil, "1.2.3.4") != nil {
		t.Error("WAF_PROTECT_PHP=false must switch it off")
	}
}

func TestAdminCanAllowAForm(t *testing.T) {
	conf := &config.Config{WAF_ENGINE: "score", WAF_SCORE_THRESHOLD: 5, WAF_LEARN: "auto", WAF_LEARN_FILE: t.TempDir() + "/learn.json", WAF_PROTECT_PHP: true, WAF_BODY_LIMIT: 4096}
	s := NewWAFService(conf, "../../../config/keywords.yml").(*WAFService)
	bad := part("PHP_SESSION_UPLOAD_PROGRESS", "1") + "--x--\r\n"
	for i := 0; i < 50; i++ {
		if s.Inspect(upload(bad), []byte(bad), "1.2.3.4") == nil {
			t.Fatal("learning must never open this by itself")
		}
	}
	s.store.Flush()
	var id string
	for _, f := range s.store.Findings() {
		if f.Name == "(shape)" {
			id = f.ID
		}
	}
	if id == "" {
		t.Fatalf("not in the list: %+v", s.store.Findings())
	}
	if _, err := s.store.Decide(id, "approve"); err != nil {
		t.Fatal(err)
	}
	if v := s.Inspect(upload(bad), []byte(bad), "1.2.3.4"); v != nil {
		t.Errorf("still stopped after approval")
	}
}
