package shape

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const ct = "multipart/form-data; boundary=XX"

func part(disposition, value string) string {
	return "--XX\r\nContent-Disposition: " + disposition + "\r\n\r\n" + value + "\r\n"
}

func rule(p *Problem) string {
	if p == nil {
		return ""
	}
	return p.Rule
}

// Harmless requests with the outline that attacks on PHP need. None of them
// does anything to a server.
var shapes = []struct{ name, contentType, body, want string }{
	{"plain form", "application/x-www-form-urlencoded", "a=1&b[]=2&menu-item-title%5B12%5D=x&acf%5Ba%5D%5Bb%5D%5Bc%5D%5Bd%5D%5Be%5D=1", ""},
	{"JSON sent as a form", "application/x-www-form-urlencoded", `{"a":"` + strings.Repeat("x", 200000) + `"}`, ""},
	{"article about PHP", "application/x-www-form-urlencoded", "content=PHP_SESSION_UPLOAD_PROGRESS+and+fastcgi_param%09SCRIPT_FILENAME+%24x", ""},
	{"nginx text", "text/plain", "fastcgi_param SCRIPT_FILENAME $document_root;\n\tPHP_ADMIN_VALUE", ""},
	{"upload", ct, part(`form-data; name="async-upload"; filename="foto; name=x [1].jpg"`, "\xff\xd8\x0f\n--X\r\n\r\n") + part(`form-data; name="action"`, "upload") + "--XX--\r\n", ""},
	{"empty file field", ct, part(`form-data; name="f"; filename=""`, "") + "--XX--", ""},
	{"mixed is not a form", "multipart/mixed; boundary=XX", part("attachment", "x"), ""},
	{"no boundary", "multipart/form-data", "x", ""},

	{"progress", ct, part(`form-data; name="PHP_SESSION_UPLOAD_PROGRESS"`, "x"), UploadProgress},
	{"progress, no quotes", ct, part(`form-data; name=PHP_SESSION_UPLOAD_PROGRESS`, "x"), UploadProgress},
	{"progress, PHP spelling", ct, part(`form-data; name=" PHP.SESSION\_UPLOAD PROGRESS"`, "x"), UploadProgress},
	{"progress, line feeds only", ct, "--XX\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\n\nx\n", UploadProgress},
	{"progress in a form", "application/x-www-form-urlencoded", "a=1&PHP%5FSESSION_UPLOAD_PROGRESS=1", UploadProgress},
	{"deep", ct, part(`form-data; name="a`+strings.Repeat("[b]", 20)+`"`, "x"), DeepName},
	{"deep file", ct, part(`form-data; name="a`+strings.Repeat("[]", 62)+`"; filename=""`, ""), DeepName},
	{"deep in a form", "application/x-www-form-urlencoded; charset=UTF-8", "a" + strings.Repeat("%5Bb%5D", 20) + "=1", DeepName},
	{"deep, last and without a value", "application/x-www-form-urlencoded", "x=1&a" + strings.Repeat("[b]", 500), DeepName},
	{"no name", ct, part(`form-data; name=""`, "x"), OddName},
	{"nameless", ct, part(`form-data`, "x"), OddName},
	{"two names", ct, part(`form-data; name="a"; name="b"`, "x"), OddName},
	{"no headers", ct, "--XX\r\n\r\nx\r\n", OddForm},
	{"other disposition", ct, part(`name=a`, "x"), OddForm},
	{"long name", ct, part(`form-data; name="`+strings.Repeat("a", 2000)+`"`, "x"), LongName},
	{"huge name in a form", "application/x-www-form-urlencoded", strings.Repeat("a", 200000) + "=1", LongName},
	{"endless header", ct, "--XX\r\n" + strings.Repeat("x:\n", 5000), PartHeader},
	{"many headers", ct, "--XX\r\nContent-Disposition: form-data; name=a\r\n" + strings.Repeat("x:\r\n", 30) + "\r\n", PartHeader},
	{"many parts", ct, strings.Repeat(part(`form-data; name="a"`, ""), 2000), ManyParts},
	{"many empty files", ct, strings.Repeat(part(`form-data; name="a[]"; filename=""`, ""), 150), ManyParts},
	{"serialized file name", ct, part(`form-data; name="f"; filename="x|O:8:\"stdClass\":0:{}"`, "x"), CodeInName},
	{"empty boundary", "multipart/form-data; boundary=", "--\n", OddForm},
	{"two boundaries", ct + "; boundary=YY", "", OddForm},
	{"comma", "multipart/form-data, boundary=XX", "", OddForm},
	{"record", "application/octet-stream", "abc\x01\x04\x00\x01\x0f\x05SCRIPT_FILENAME/a.php", FastCGI},
	{"record, long value", "text/plain", "\x0f\x80\x00\x01\x00PHP_ADMIN_VALUEx", FastCGI},
}

func TestShapes(t *testing.T) {
	for _, c := range shapes {
		if got := rule(Scan(c.contentType, []byte(c.body))); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The verdict must not depend on how the network cuts the body, or on where in
// it the problem is.
func TestShapesInAStream(t *testing.T) {
	for _, c := range shapes {
		if len(c.body) > 50000 {
			continue
		}
		for _, cut := range []func(io.Reader) io.Reader{iotest.OneByteReader, iotest.HalfReader, iotest.DataErrReader} {
			body := c.body
			if c.contentType == ct && c.want != "" {
				body = part(`form-data; name="pad"; filename="a.bin"`, strings.Repeat("0123456789abcdef", 1000)) + body
			}
			got := ""
			g := Guard(io.NopCloser(cut(strings.NewReader(body))), c.contentType, func(p *Problem) bool { got = p.Rule; return true })
			b, err := io.ReadAll(g)
			if got != c.want {
				t.Errorf("%s: %q, want %q", c.name, got, c.want)
			}
			var p *Problem
			if c.want == "" && (err != nil || string(b) != body) || c.want != "" && !errors.As(err, &p) {
				t.Errorf("%s: read %d of %d bytes, %v", c.name, len(b), len(body), err)
			}
		}
	}
}

func TestHead(t *testing.T) {
	for _, c := range []struct{ url, cookie, want string }{
		{"/?a[b]=1&c", "PHPSESSID=abc123,-; x=1", ""},
		{"/", "PHPSESSID=abc%2C1", ""},
		{"/?a" + strings.Repeat("[b]", 20) + "=1", "", DeepName},
		{"/", "PHPSESSID=a:1:{}", SessionID},
		{"/", "PHPSESSID=" + strings.Repeat("a", 300), SessionID},
		{"/", "PHPSESSID[a]=1", SessionID},
	} {
		r := httptest.NewRequest("GET", c.url, nil)
		r.Header.Set("Cookie", c.cookie)
		if got := rule(Head(r)); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.url, c.cookie, got, c.want)
		}
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header["Content-Type"] = []string{"text/plain", ct}
	if rule(Head(r)) != OddForm {
		t.Error("two Content-Type headers")
	}
}

func TestSpeed(t *testing.T) {
	var form bytes.Buffer
	w := multipart.NewWriter(&form)
	f, _ := w.CreateFormFile("f", "a.bin")
	f.Write(bytes.Repeat([]byte("0123456789abcde\n"), 4<<20)) // 64 MB
	w.Close()
	for name, body := range map[string][2]string{
		"upload":       {w.FormDataContentType(), form.String()},
		"near misses":  {ct, strings.Repeat("\n--X", 8<<20)},
		"small parts":  {ct, strings.Repeat(part("form-data; name=a", ""), 1400)},
		"small fields": {"application/x-www-form-urlencoded", strings.Repeat("a%5Bb%5D=1&", 1<<20)},
		"names":        {"text/plain", strings.Repeat("SCRIPT_FILENAME", 1<<20)},
	} {
		start := time.Now()
		g := Guard(io.NopCloser(strings.NewReader(body[1])), body[0], func(*Problem) bool { return true })
		n, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{g}, make([]byte, 32<<10))
		d := time.Since(start)
		t.Logf("%s: %d MB in %v", name, n>>20, d)
		if err != nil || d > 10*time.Second {
			t.Errorf("%s: %v after %v", name, err, d)
		}
	}
}
