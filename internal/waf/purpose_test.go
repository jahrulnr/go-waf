package waf

import (
	"encoding/base64"
	"testing"
)

const jsonType, xmlType = "application/json", "text/xml"

func TestPurpose(t *testing.T) {
	e := New(testWords, 5, true, nil)
	for want, list := range map[string][]request{
		"sqli-in-order": {
			{url: "/wp-admin/admin.php?page=x&orderby=SLE%2F*EP(6)"},
			{url: "/", body: form("params[order_by]", "id'")},
			{url: "/api", contentType: jsonType, body: `{"list":{"sort_by":"name` + "`" + `"}}`},
		},
		"sqli-in-id":     {{url: "/?product_id=12'"}, {url: "/?id=12)+x"}, {url: "/", contentType: jsonType, body: `{"userId":"7\""}`}},
		"sqli-operator":  {{url: "/", body: form("params[order_intent_key]", "IS NOT NULL")}},
		"sqli-in-column": {{url: "/", body: form("filters", `[{"field":"color`+"`"+`"}]`)}},
		"path-detour":    {{url: "/app/down.php?dw=docs/../docs/a.png"}},
		"code-callback":  {{url: "/?validate=system"}, {url: "/?rule=required%7Cpassthru"}},
		"upload-name": {{url: "/", contentType: jsonType, body: `{"file_name":"a.php"}`},
			{url: "/", contentType: "text/plain", body: base64.StdEncoding.EncodeToString([]byte(`{"action":"save","file_name":"a.phtml","x":1}`))}},
		"ssrf-inward": {{url: "/", contentType: jsonType, body: `{"domain":"http://127.0.0.1"}`}, {url: "/?u=http://[::ffff:169.254.169.254]/x"}, {url: "/?u=http://2130706433/"}},
		"cmd-args":    {{url: "/streams/a", contentType: "application/x-yaml", body: "command:\n  name: sh\n  args: [ \"-c\", \"echo hi\" ]\n"}},
		"soap-array": {{url: "/soap", contentType: xmlType, body: `<a:x xmlns:e="u" e:arraySize="">1</a:x>`},
			{url: "/soap", contentType: xmlType, body: `<a:x e:arraySize="2 x">1</a:x>`},
			{url: "/soap", contentType: xmlType, body: `<a:x e:arrayType="xsd:string[-1]">1</a:x>`}},
	} {
		for _, q := range list {
			r, b := q.build()
			v := e.Check(r, b)
			ok := false
			for _, h := range v.Hits {
				ok = ok || h.Rule == want
			}
			if !ok || !v.Block {
				t.Errorf("%s: %s %s got %v", want, q.url, q.body, v.Hits)
			}
		}
	}
	for _, q := range []request{
		{url: "/shop/?orderby=price-desc&order=ASC&paged=2"},
		{url: "/wp-json/wp/v2/posts?orderby[date]=desc&include=1,2"},
		{url: "/?s=is+null"}, {url: "/?s=phpinfo"}, {url: "/?s=system"}, {url: "/?q=O'Brien"},
		{url: "/?post_id=12)"}, {url: "/?id=12-blue-shoes"}, {url: "/?color=red%7Cblue"}, {url: "/?theme=system&mode=exec"},
		{url: "/wp-login.php?redirect_to=http://localhost/wp-admin/"},
		{url: "/x", body: form("url", "http://localhost:8080/"), headers: nil},
		{url: "/", body: form("file", "functions.php", "theme", "twentytwentyfive")},
		{url: "/", body: form("note", "use `code` and ../file")},
		{url: "/", body: form("size", `5"`, "file_name", "holiday.jpg")},
		{url: "/soap", contentType: xmlType, body: `<a:x e:arrayType="xsd:string[2]" /><b:x e:arrayType="ns:T[][2,3]" /><c:x e:arraySize="2 3" /><d:x e:arraySize="* 3" />`},
		{url: "/", contentType: "text/plain", body: base64.StdEncoding.EncodeToString([]byte(`{"action":"save","title":"a nice day"}`))},
		{url: "/own", body: form("redirect_to", "http://203.0.113.9/wp-admin/")},
	} {
		r, b := q.build()
		if q.url == "/own" {
			r.Host = "203.0.113.9"
		}
		if q.url == "/x" {
			r.Host = "localhost:8080" // a developer's machine
		}
		if v := e.Check(r, b); v.Block {
			t.Errorf("stopped %s %s: %v", q.url, q.body, v.Hits)
		}
	}
}
