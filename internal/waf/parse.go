// Package waf decides whether a request may pass. It splits the request into
// fields, scores each field with package detect, applies what package learn
// knows about the site, and compares the result with a threshold.
package waf

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

const (
	maxFields = 2000 // PHP reads 1000 by default
	maxDepth  = 32
)

// Request is an HTTP request split into fields.
type Request struct {
	Method  string
	Path    string // decoded once, as the backend sees it
	RawPath string
	Fields  []detect.Field
	Login   bool            // carries a session or an Authorization header
	places  []string        // set when the admin has rules
	rest    strings.Builder // the values that came after maxFields
}

func (q *Request) add(z detect.Zone, name, value string) {
	if len(q.Fields) >= maxFields {
		q.rest.WriteString(value)
		q.rest.WriteByte('\n')
		return
	}
	q.Fields = append(q.Fields, detect.Field{Zone: z, Name: name, Value: value})
}

// addPair adds a parameter. A name that is more than a name is a value too:
// "id[0;drop table x]=1" carries its payload on the left side.
func (q *Request) addPair(z detect.Zone, name, value string) {
	if !plainName(name) {
		q.add(z, "(name)", name)
		name = cleanName(name)
	}
	q.add(z, name, value)
}

func plainName(s string) bool {
	if len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '[' || c == ']') {
			return false
		}
	}
	return true
}

func cleanName(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x80 && plainName(string(r)) {
			return r
		}
		return '_'
	}, s)
}

// Parse splits a request. body is the part of the body that may be inspected;
// nil means that bodies are not inspected.
func Parse(r *http.Request, body []byte, headers bool) *Request {
	q := &Request{Method: r.Method, RawPath: r.URL.EscapedPath(), Path: r.URL.Path}
	rawQuery := r.URL.RawQuery
	q.add(detect.ZonePath, "", q.Path)
	q.pairs(detect.ZoneQuery, rawQuery)
	if headers {
		q.headers(r.Header)
	}
	q.Login = r.Header.Get("Authorization") != ""
	for _, c := range r.Header["Cookie"] {
		q.Login = q.Login || sessionCookie(c)
	}
	if len(body) > 0 {
		q.body(r.Header.Get("Content-Type"), body)
	}
	if q.rest.Len() > 0 { // hiding behind thousands of fields does not help
		q.Fields = append(q.Fields, detect.Field{Zone: detect.ZoneRaw, Name: "(rest)", Value: q.rest.String()})
	}
	return q
}

// sessionCookie recognises the log-in cookies of WordPress.
func sessionCookie(c string) bool {
	return strings.Contains(c, "wordpress_logged_in_") || strings.Contains(c, "wordpress_sec_")
}

func (q *Request) pairs(z detect.Zone, s string) {
	for s != "" {
		var p string
		p, s, _ = strings.Cut(s, "&")
		if p == "" {
			continue
		}
		k, v, eq := strings.Cut(p, "=")
		k = detect.Unescape(k)
		if !eq {
			// "?<script>" has no name at all.
			q.add(z, "(name)", k)
			continue
		}
		q.nested(z, k, detect.Unescape(v), 2)
	}
}

// nested adds a parameter and opens JSON that is packed inside it, which page
// builders and the WordPress customizer do a lot.
func (q *Request) nested(z detect.Zone, name, value string, depth int) {
	if depth > 0 && len(value) > 1 && (value[0] == '{' || value[0] == '[') {
		n := len(q.Fields)
		if q.json(z, name, []byte(value), depth-1) {
			return
		}
		q.Fields = q.Fields[:n]
	}
	q.addPair(z, name, value)
}

func (q *Request) json(z detect.Zone, prefix string, b []byte, depth int) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type level struct {
		name  string
		array bool
		key   bool // the next string is a key
	}
	stack := make([]level, 0, 8)
	name := prefix
	for {
		t, err := dec.Token()
		if err == io.EOF {
			return len(stack) == 0
		}
		if err != nil {
			return false
		}
		top := len(stack) - 1
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(stack) >= maxDepth {
					return false
				}
				if d == '[' {
					name += "[]"
				}
				stack = append(stack, level{name: name, array: d == '[', key: d == '{'})
			default:
				stack = stack[:top]
				if top > 0 {
					stack[top-1].key = !stack[top-1].array
					name = stack[top-1].name
				}
			}
			continue
		}
		if top >= 0 && stack[top].key {
			k, _ := t.(string)
			if !plainName(k) {
				q.add(z, "(name)", k)
				k = cleanName(k)
			} else if strings.HasPrefix(k, "$") {
				q.add(z, "(name)", k)
			}
			name = k
			if stack[top].name != "" {
				name = stack[top].name + "." + k
			}
			stack[top].key = false
			continue
		}
		switch v := t.(type) {
		case string:
			q.nested(z, name, v, depth)
		case json.Number:
			q.add(z, name, v.String())
		}
		if top >= 0 {
			stack[top].key = !stack[top].array
			if stack[top].array {
				name = stack[top].name
			}
		}
	}
}

func (q *Request) body(contentType string, b []byte) {
	ct, params, _ := mime.ParseMediaType(contentType)
	if ct == "" {
		ct = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	trimmed := bytes.TrimLeft(b, " \t\r\n\ufeff")
	switch {
	case ct == "application/x-www-form-urlencoded":
		q.pairs(detect.ZoneBody, string(b))
	case strings.HasPrefix(ct, "multipart/") && params["boundary"] != "":
		if !q.multipart(b, params["boundary"]) {
			q.add(detect.ZoneRaw, "(body)", string(b))
		}
	case strings.HasSuffix(ct, "json"), ct == "" || strings.HasPrefix(ct, "text/plain"):
		n := len(q.Fields)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"') && q.json(detect.ZoneBody, "", trimmed, 2) {
			return
		}
		q.Fields = q.Fields[:n]
		if d, ok := detect.DecodeText(string(bytes.TrimSpace(b))); ok && (d[0] == '{' || d[0] == '[') && q.json(detect.ZoneBody, "", []byte(d), 2) {
			return // the whole body is JSON in base64
		}
		q.Fields = q.Fields[:n]
		if ct == "" && bytes.IndexByte(b, '=') > 0 {
			q.pairs(detect.ZoneBody, string(b))
			return
		}
		q.add(detect.ZoneRaw, "(body)", string(b))
	case strings.HasSuffix(ct, "xml"), len(trimmed) > 0 && trimmed[0] == '<':
		q.xml(string(trimmed))
	case strings.HasPrefix(ct, "image/"), strings.HasPrefix(ct, "video/"), strings.HasPrefix(ct, "audio/"), strings.HasPrefix(ct, "font/"),
		ct == "application/octet-stream", ct == "application/zip", ct == "application/gzip", ct == "application/pdf",
		strings.HasPrefix(ct, "application/x-git-"), strings.HasPrefix(ct, "application/grpc"):
		// Binary: there is no text to read.
	default:
		q.add(detect.ZoneRaw, "(body)", string(b))
	}
}

func (q *Request) multipart(b []byte, boundary string) bool {
	mr := multipart.NewReader(bytes.NewReader(b), boundary)
	parts := 0
	for {
		p, err := mr.NextRawPart()
		if err != nil {
			// A body that is cut at the inspection limit ends early.
			return parts > 0
		}
		parts++
		_, disp, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		if err != nil {
			q.add(detect.ZoneRaw, "(part)", p.Header.Get("Content-Disposition"))
		}
		name := disp["name"]
		file, isFile := disp["filename"]
		if !isFile {
			v, _ := io.ReadAll(p)
			q.nested(detect.ZoneBody, name, string(v), 2)
			continue
		}
		head := make([]byte, 4096)
		n, _ := io.ReadFull(p, head)
		q.add(detect.ZoneFile, cleanName(name), file)
		if text := head[:n]; bytes.IndexByte(text, 0) < 0 {
			q.add(detect.ZoneFile, "(content)", string(text))
		}
	}
}

// xml adds the declarations at the top as they are and all text between tags
// as one value, so the markup itself does not look like an attack.
func (q *Request) xml(s string) {
	var text, decl strings.Builder
	for i := 0; i < len(s); {
		lt := strings.IndexByte(s[i:], '<')
		if lt < 0 {
			text.WriteString(s[i:])
			break
		}
		if t := strings.TrimSpace(s[i : i+lt]); t != "" {
			text.WriteString(t)
			text.WriteByte('\n')
		}
		i += lt
		if strings.HasPrefix(s[i:], "<![CDATA[") {
			end := strings.Index(s[i:], "]]>")
			if end < 0 {
				end = len(s) - i
			}
			text.WriteString(s[i+9 : max(i+9, i+end)])
			text.WriteByte('\n')
			i += min(end+3, len(s)-i)
			continue
		}
		end := strings.IndexByte(s[i:], '>')
		if strings.HasPrefix(s[i:], "<!") {
			// The internal subset of a DOCTYPE holds > characters itself.
			if br := strings.IndexByte(s[i:], '['); br >= 0 && (end < 0 || br < end) {
				if e := strings.Index(s[i:], "]"); e >= 0 {
					end = e + max(0, strings.IndexByte(s[i+e:], '>'))
				}
			}
		}
		if end < 0 {
			end = len(s) - i - 1
		}
		tag := s[i : i+end+1]
		if decl.Len() < 64<<10 && (strings.HasPrefix(tag, "<!") || strings.Contains(tag, ":") || strings.HasPrefix(tag, "<?") || strings.ContainsAny(tag, "=&")) {
			decl.WriteString(tag)
			decl.WriteByte('\n')
		}
		i += end + 1
	}
	if decl.Len() > 0 {
		q.add(detect.ZoneRaw, "(xml)", decl.String())
	}
	if text.Len() > 0 {
		q.add(detect.ZoneBody, "(xml)", text.String())
	}
}

// quietHeaders have a fixed syntax full of quotes, commas and semicolons.
// They are only checked for the few tricks that work in any header.
func quietHeader(k string) bool {
	switch k {
	case "Accept", "Accept-Language", "Accept-Encoding", "Accept-Charset", "Connection", "Content-Type", "Content-Length",
		"Cache-Control", "Pragma", "If-None-Match", "If-Modified-Since", "If-Match", "If-Range", "Range", "Te", "Trailer", "Upgrade",
		"Upgrade-Insecure-Requests", "Dnt", "Priority", "Via", "Authorization", "Proxy-Authorization", "X-Wp-Nonce", "Origin", "Host",
		"Forwarded", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Ssl", "X-Requested-With", "Cf-Visitor", "Cf-Ray", "Traceparent", "Tracestate",
		"Alt-Used", "Purpose", "Save-Data", "X-Csrf-Token", "X-Xsrf-Token", "Access-Control-Request-Headers", "Access-Control-Request-Method":
		return true
	}
	return strings.HasPrefix(k, "Sec-")
}

func (q *Request) headers(h http.Header) {
	for k, vs := range h {
		for _, v := range vs {
			if v == "" {
				continue
			}
			switch {
			case k == "Cookie":
				q.cookies(v)
			case k == "Referer":
				q.referer(v)
			case quietHeader(k):
				if strings.Contains(v, "${") || strings.Contains(v, "()") || strings.Contains(v, "%{") || strings.Contains(v, "../") {
					q.add(detect.ZoneHeader, strings.ToLower(k), v)
				}
			case k == "X-Forwarded-For", k == "X-Real-Ip", k == "Cf-Connecting-Ip", k == "True-Client-Ip", k == "X-Client-Ip":
				if strings.Trim(v, "0123456789abcdefABCDEF.:, []") != "" {
					q.add(detect.ZoneHeader, strings.ToLower(k), v)
				}
			default:
				q.add(detect.ZoneHeader, strings.ToLower(k), detect.Unescape2(v))
			}
		}
	}
}

func (q *Request) cookies(s string) {
	for s != "" {
		var c string
		c, s, _ = strings.Cut(s, ";")
		k, v, eq := strings.Cut(strings.TrimSpace(c), "=")
		if !eq {
			k, v = "(name)", k
		}
		if v != "" {
			q.addPair(detect.ZoneCookie, k, detect.Unescape2(v))
		}
	}
}

// referer is the address of another page, often a search result. Its query is
// read like a query, not as one long string of & and =.
func (q *Request) referer(v string) {
	base, query, _ := strings.Cut(v, "?")
	q.add(detect.ZoneHeader, "referer", detect.Unescape2(base))
	query, _, _ = strings.Cut(query, "#")
	for query != "" {
		var p string
		p, query, _ = strings.Cut(query, "&")
		k, val, eq := strings.Cut(p, "=")
		if !eq {
			val = k
		}
		if val != "" {
			q.add(detect.ZoneHeader, "referer", detect.Unescape(val))
		}
	}
}
