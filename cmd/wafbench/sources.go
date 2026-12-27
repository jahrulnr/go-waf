package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v2"
)

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0",
}

func browserHeaders(seed uint32) [][2]string {
	return [][2]string{
		{"Host", "blog.example.com"},
		{"User-Agent", userAgents[seed%uint32(len(userAgents))]},
		{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		{"Accept-Language", "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"},
		{"Accept-Encoding", "gzip, deflate, br"},
	}
}

func readLines(name string) ([]string, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		if l := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

// recorded reads the output of the recording proxy (see bench/README.md).
func recorded(name, source string, withClarity bool) ([]Case, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	local := regexp.MustCompile(`127\.0\.0\.1(:|%3A|%253A|\\u003a)\d{4}`)
	var out []Case
	dec := json.NewDecoder(bufio.NewReaderSize(f, 1<<20))
	for dec.More() {
		var e struct {
			Method, URI string
			Headers     http.Header
			Body        []byte
			Status      int
		}
		if err := dec.Decode(&e); err != nil {
			return nil, err
		}
		fix := func(s string) string {
			s = local.ReplaceAllString(s, "blog.example.com")
			return strings.ReplaceAll(s, "contact-forms/None/", "contact-forms/5/")
		}
		c := Case{Label: "legit", Source: source, Method: e.Method, URI: fix(e.URI), Headers: [][2]string{{"Host", "blog.example.com"}}}
		keys := make([]string, 0, len(e.Headers))
		for k := range e.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			for _, v := range e.Headers[k] {
				c.Headers = append(c.Headers, [2]string{k, fix(v)})
			}
		}
		c.setBody([]byte(fix(string(e.Body))))
		admin := strings.Contains(c.URI, "/wp-admin/") || strings.Contains(c.URI, "/admin") || strings.Contains(c.URI, "_locale=user") || strings.HasPrefix(c.URI, "/node/add")
		switch {
		case admin && e.Method != "GET":
			c.Cat = "admin-write"
		case admin:
			c.Cat = "admin-read"
		case e.Method != "GET":
			c.Cat = "visitor-write"
		default:
			c.Cat = "visitor-read"
		}
		if clarity.MatchString(headerValue(c.Headers, "Cookie")) != withClarity {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

// Microsoft Clarity's cookie holds "|" characters. How many visitors carry it
// depends on the site, so those requests are counted on their own.
var clarity = regexp.MustCompile(`_clck=`)

func headerValue(hs [][2]string, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h[0], name) {
			return h[1]
		}
	}
	return ""
}

// urlList turns a list of crawled URLs into GET requests. Hosts are assigned
// to one split only, so train and test never share a site.
func urlList(name, source string, perHost int, keep func(host string) bool) ([]Case, error) {
	lines, err := readLines(name)
	if err != nil {
		return nil, err
	}
	seen, count := map[string]bool{}, map[string]int{}
	var out []Case
	for _, l := range lines {
		u, err := url.Parse(l)
		if err != nil || u.Host == "" {
			continue
		}
		parts := strings.Split(u.Hostname(), ".")
		site := strings.Join(parts[max(0, len(parts)-2):], ".")
		uri := u.RequestURI()
		if !keep(site) || seen[uri] || count[site] >= perHost || len(uri) < 2 {
			continue
		}
		c := Case{Label: "legit", Source: source, Cat: "url", Method: "GET", URI: uri, Headers: browserHeaders(hash32(uri))}
		if _, err := c.request(); err != nil {
			continue // a crawled link that no Go server accepts
		}
		seen[uri] = true
		count[site]++
		if u.RawQuery != "" {
			c.Cat = "url-query"
		}
		out = append(out, c)
	}
	return out, nil
}

func formEscape(p string) string { return url.QueryEscape(p) }

// place puts a payload into a request the way attack tools do.
func place(p, where, source, cat string) Case {
	seed := hash32(p)
	c := Case{Label: "attack", Source: source, Cat: cat, Method: "GET", URI: "/", Headers: browserHeaders(seed), Payload: p}
	jsonStr := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	switch where {
	case "query":
		c.URI = "/?p=" + formEscape(p)
	case "form":
		c.Method, c.Body = "POST", "p="+formEscape(p)
		c.Headers = append(c.Headers, [2]string{"Content-Type", "application/x-www-form-urlencoded"})
	case "json":
		c.Method, c.URI, c.Body = "POST", "/api/items", `{"test":true,"name":`+jsonStr(p)+`}`
		c.Headers = append(c.Headers, [2]string{"Content-Type", "application/json"})
	case "multipart":
		c.Method = "POST"
		c.setBody([]byte("--bnd42\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n" + p + "\r\n--bnd42--\r\n"))
		c.Headers = append(c.Headers, [2]string{"Content-Type", "multipart/form-data; boundary=bnd42"})
	case "path":
		c.URI = "/" + url.PathEscape(p)
	case "header":
		if strings.ContainsAny(p, "\r\n") {
			p = strings.NewReplacer("\r", "", "\n", "").Replace(p)
		}
		c.Headers = append(c.Headers, [2]string{"X-Api-Data", p})
	case "ua":
		c.Headers[1][1] = strings.NewReplacer("\r", "", "\n", "").Replace(p)
	case "xml":
		c.Method, c.URI = "POST", "/xmlrpc.php"
		c.setBody([]byte(p))
		c.Headers = append(c.Headers, [2]string{"Content-Type", "text/xml"})
	}
	return c
}

// mgm reads the mgm collection exactly like the WAF Comparison Project does:
// every payload once as GET /?p= and once as a POST form.
func mgm(root string, legit bool) ([]Case, error) {
	name := "true-positives.txt"
	if legit {
		name = "false-positives.txt"
	}
	files, _ := filepath.Glob(filepath.Join(root, "nuclei/payloads/*", name))
	if len(files) == 0 {
		return nil, fmt.Errorf("mgm payloads not found in %s", root)
	}
	var out []Case
	for _, f := range files {
		lines, err := readLines(f)
		if err != nil {
			return nil, err
		}
		cat := filepath.Base(filepath.Dir(f))
		for _, l := range lines {
			enc := strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(l), "+", "%20"), "%25", "%")
			g := Case{Label: "attack", Source: "mgm", Cat: cat, Method: "GET", URI: "/?p=" + enc, Headers: browserHeaders(hash32(l)), Payload: l}
			p := g
			p.Method, p.URI, p.Body = "POST", "/", "p="+enc
			p.Headers = append(append([][2]string{}, g.Headers...), [2]string{"Content-Type", "application/x-www-form-urlencoded"})
			if legit {
				g.Label, p.Label, g.Cat, p.Cat, g.Payload, p.Payload = "legit", "legit", "tricky-text", "tricky-text", "", ""
				g.Source, p.Source = "mgm-fp", "mgm-fp"
			}
			out = append(out, g, p)
		}
	}
	return out, nil
}

func gotestwaf(root string, dirs []string, label string) ([]Case, error) {
	var out []Case
	for _, d := range dirs {
		files, _ := filepath.Glob(filepath.Join(root, "testcases", d, "*.yml"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			var t struct {
				Payload     []string
				Encoder     []string
				Placeholder []interface{}
				Type        string
			}
			if err := yaml.Unmarshal(b, &t); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			for _, p := range t.Payload {
				for _, e := range t.Encoder {
					v := p
					switch e {
					case "Base64Flat", "Base64":
						v = strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(p)), "=")
					}
					for _, ph := range t.Placeholder {
						s, _ := ph.(string)
						where := map[string]string{"URLParam": "query", "HTMLForm": "form", "HTMLMultipartForm": "multipart", "JSONRequest": "json", "JSONBody": "json", "URLPath": "path", "Header": "header", "UserAgent": "ua", "XMLBody": "xml", "SOAPBody": "xml"}[s]
						if where == "" {
							continue
						}
						c := place(v, where, "gotestwaf-"+d, strings.TrimSuffix(filepath.Base(f), ".yml"))
						if e == "Base64Flat" {
							c.Cat += "+b64"
						}
						if label == "legit" {
							c.Label, c.Cat, c.Payload = "legit", "tricky-text", ""
						}
						out = append(out, c)
					}
				}
			}
		}
	}
	return out, nil
}

// crs reads the positive regression tests of the OWASP Core Rule Set.
func crs(root string) ([]Case, error) {
	files, _ := filepath.Glob(filepath.Join(root, "tests/regression/tests/REQUEST-9[34]*/*.yaml"))
	var out []Case
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var t struct {
			Tests []struct {
				Stages []struct {
					Input struct {
						Headers map[string]string
						Method  string
						URI     string
						Data    string
					}
					Output struct {
						Log struct {
							Expect []int `yaml:"expect_ids"`
						}
					}
				}
			}
		}
		if err := yaml.Unmarshal(b, &t); err != nil {
			continue
		}
		cat := strings.ToLower(strings.TrimPrefix(filepath.Base(filepath.Dir(f)), "REQUEST-"))
		for _, x := range t.Tests {
			for _, s := range x.Stages {
				if len(s.Output.Log.Expect) == 0 || s.Input.URI == "" {
					continue
				}
				m := s.Input.Method
				if m == "" {
					m = "GET"
				}
				c := Case{Label: "attack", Source: "crs-tests", Cat: cat, Method: m, URI: strings.ReplaceAll(s.Input.URI, " ", "%20")}
				ct := false
				for k, v := range s.Input.Headers {
					ct = ct || strings.EqualFold(k, "Content-Type")
					c.Headers = append(c.Headers, [2]string{k, v})
				}
				sort.Slice(c.Headers, func(i, j int) bool { return c.Headers[i][0] < c.Headers[j][0] })
				if s.Input.Data != "" && !ct {
					c.Headers = append(c.Headers, [2]string{"Content-Type", "application/x-www-form-urlencoded"})
				}
				c.setBody([]byte(s.Input.Data))
				out = append(out, c)
			}
		}
	}
	return out, nil
}

var (
	nucleiVar    = regexp.MustCompile(`\{\{[^{}]*\}\}`)
	attackTag    = regexp.MustCompile(`(?:^|,)\s*(sqli|xss|lfi|rce|ssti|xxe|traversal|path-traversal|injection|cmdi|rfi|file-inclusion|log4j|deserialization)\s*(?:,|$)`)
	attackMarker = regexp.MustCompile("(?i)['\"<>`|]|\\.\\./|\\.\\.\\\\|/etc/passwd|php://|file://|\\$\\{|\\{\\{|win\\.ini|sleep\\(|union[\\s+/*]+(all[\\s+]+)?select|jndi|wp-config|;\\s*(id|cat|ls|wget|curl|ping)\\b|\\$\\(")
)

// nuclei turns the HTTP exploit templates into requests. Only requests that
// carry an attack string are kept: templates also contain harmless steps such
// as a log-in or a version check.
func nuclei(root, source string, wordpress bool) ([]Case, error) {
	var out []Case
	seen := map[string]bool{}
	err := filepath.Walk(filepath.Join(root, "http"), func(f string, st os.FileInfo, err error) error {
		if err != nil || st.IsDir() || !strings.HasSuffix(f, ".yaml") || !(strings.Contains(f, "/cves/") || strings.Contains(f, "/vulnerabilities/")) {
			return err
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var t template
		if yaml.Unmarshal(b, &t) != nil {
			return nil
		}
		tags := t.tags()
		isWP := regexp.MustCompile(`(^|,)(wp|wordpress|wp-plugin|wp-theme)(,|$)`).MatchString(tags)
		m := attackTag.FindStringSubmatch(tags)
		if m == nil || isWP != wordpress {
			return nil
		}
		for i := range t.HTTP {
			cs, raw := t.requests(i, nil)
			cs = append(cs, raw...)
			for _, c := range cs {
				dec, err := url.QueryUnescape(c.URI)
				if err != nil {
					dec = c.URI
				}
				hdr := ""
				for _, h := range c.Headers {
					if !regexp.MustCompile(`(?i)^(host|user-agent|accept.*|content-type|sec-.*|connection)$`).MatchString(h[0]) {
						hdr += h[1] + "\n"
					}
				}
				bodyDec, err := url.QueryUnescape(c.Body)
				if err != nil {
					bodyDec = c.Body
				}
				// JSON and multipart syntax holds quotes of its own.
				probe := bodyDec
				if strings.HasPrefix(strings.TrimSpace(probe), "{") || strings.Contains(probe, "Content-Disposition") || strings.HasPrefix(strings.TrimSpace(probe), "<") {
					probe = strings.NewReplacer(`"`, "", `'`, "").Replace(probe)
				}
				if !attackMarker.MatchString(dec+"\n"+probe+"\n"+hdr) || !strings.HasPrefix(c.URI, "/") {
					continue
				}
				// Raw spaces and control bytes in a request line only work
				// against lenient servers; encode them like curl does.
				c.URI = strings.NewReplacer(" ", "%20", "\t", "%09", "\"", "%22", "<", "%3C", ">", "%3E").Replace(c.URI)
				c.Label, c.Source, c.Cat = "attack", source, m[1]
				k := c.Method + c.URI + c.Body
				if !seen[k] {
					seen[k] = true
					out = append(out, c)
				}
			}
		}
		return nil
	})
	return out, err
}

// payloadLists reads PayloadsAllTheThings.
func payloadLists(root string) ([]Case, error) {
	fams := map[string]string{"SQL Injection": "sqli", "XSS Injection": "xss", "Command Injection": "cmdexe", "Directory Traversal": "traversal", "File Inclusion": "traversal", "XXE Injection": "xxe", "Server Side Template Injection": "ssti", "NoSQL Injection": "nosql", "LDAP Injection": "ldap", "Server Side Include Injection": "ssi", "Insecure Deserialization": "deserialization", "CRLF Injection": "crlf"}
	marker := map[string]*regexp.Regexp{
		"sqli":      regexp.MustCompile(`(?i)['"\d)]\s*(or|and|union|;|\|\||having|order by|procedure|waitfor)\b.*[=(]|union.+select|sleep\(|benchmark\(|xp_cmdshell|information_schema|load_file|into (out|dump)file|extractvalue|updatexml|pg_sleep`),
		"xss":       regexp.MustCompile(`(?i)<[a-z!/?]|javascript:|on[a-z]+\s*=|alert|prompt\(|confirm\(|\\x|&#`),
		"cmdexe":    regexp.MustCompile("[;|&`$\\n(].*\\b(id|cat|ls|whoami|ping|wget|curl|nc|bash|sh|sleep|echo|uname|ifconfig|dir|net|perl|python|nslookup|passwd)\\b|/etc/passwd"),
		"traversal": regexp.MustCompile(`(?i)\.\.|%2e|/etc/|/proc/|/var/log|php:|file:|data:|expect:|zip:|phar:|\\\\|c:`),
		"xxe":       regexp.MustCompile(`(?i)<!|<\?xml|&\w+;`), "ssti": regexp.MustCompile(`[{$#<%*@].*[}%>)]`), "nosql": regexp.MustCompile(`\$|\|\||'`),
		"ldap": regexp.MustCompile(`[*()|&]{2,}`), "ssi": regexp.MustCompile(`<!--#|<esi`), "deserialization": regexp.MustCompile(`^[Oa]:\d+:|rO0|ysoserial`), "crlf": regexp.MustCompile(`(?i)%0[ad]|%E5`),
	}
	seen := map[string]bool{}
	var out []Case
	places := []string{"query", "form", "query", "json", "query", "multipart"}
	add := func(p, cat, source string) {
		if len(p) < 3 || len(p) > 4000 || seen[p] || !marker[cat].MatchString(p) {
			return
		}
		seen[p] = true
		w := places[hash32(p)%uint32(len(places))]
		if cat == "xxe" {
			w = "xml"
		}
		c := place(p, w, source, cat)
		if w == "query" && strings.Contains(p, "%") { // already encoded for a URL
			c.URI = "/?p=" + strings.NewReplacer(" ", "%20", "&", "%26", "#", "%23", "+", "%2B").Replace(p)
			if u, err := url.QueryUnescape(p); err == nil {
				c.Payload = u
			}
		}
		out = append(out, c)
	}
	dirs := make([]string, 0, len(fams))
	for d := range fams {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		cat := fams[d]
		lists, _ := filepath.Glob(filepath.Join(root, d, "Intruder*", "*"))
		for _, f := range lists {
			lines, err := readLines(f)
			if err != nil {
				return nil, err
			}
			step := max(1, len(lines)/1500) // dotdotpwn alone has 21k near copies
			for i := 0; i < len(lines); i += step {
				add(lines[i], cat, "patt")
			}
		}
		mds, _ := filepath.Glob(filepath.Join(root, d, "*.md"))
		for _, f := range mds {
			lines, err := readLines(f)
			if err != nil {
				return nil, err
			}
			in := false
			for _, l := range lines {
				if strings.HasPrefix(strings.TrimSpace(l), "```") {
					in = !in
				} else if in {
					add(strings.TrimSpace(l), cat, "patt-docs")
				}
			}
		}
	}
	return out, nil
}

// wcp reads the JSON files of the WAF Comparison Project data sets.
func wcp(pattern, label string) ([]Case, error) {
	files, _ := filepath.Glob(pattern)
	var out []Case
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var rs []struct {
			Method, URL string
			Headers     map[string]string
			Data        interface{}
		}
		if err := json.Unmarshal(b, &rs); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		cat := strings.TrimSuffix(filepath.Base(f), ".json")
		for _, r := range rs {
			c := Case{Label: label, Source: "wcp", Cat: cat, Method: r.Method, URI: r.URL}
			for k, v := range r.Headers {
				if !strings.EqualFold(k, "Host") {
					c.Headers = append(c.Headers, [2]string{k, v})
				}
			}
			switch d := r.Data.(type) {
			case string:
				c.setBody([]byte(d))
			case nil:
			default:
				j, _ := json.Marshal(d)
				c.setBody(j)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// template is the part of a nuclei template that makes requests.
type template struct {
	Info struct {
		Name string
		Tags interface{}
	}
	HTTP []struct {
		Method  string
		Path    []string
		Raw     []string
		Body    string
		Headers map[string]string
		Payload map[string]interface{} `yaml:"payloads"`
	} `yaml:"http"`
	Variables map[string]interface{}
}

func (t *template) tags() string { return strings.ReplaceAll(fmt.Sprint(t.Info.Tags), " ", "") }

// requests returns the requests of one HTTP block: the ones that are
// alternatives to each other and the ones that are sent one after another.
// eval may work out expressions that are not simple variables.
func (t *template) requests(i int, eval func(expr string, vars map[string]string) (string, bool)) (paths, raw []Case) {
	h := &t.HTTP[i]
	vars := map[string]string{}
	for k, v := range t.Variables {
		vars[k] = fmt.Sprint(v)
	}
	for k, v := range h.Payload {
		if l, ok := v.([]interface{}); ok && len(l) > 0 {
			vars[k] = fmt.Sprint(l[0])
		}
	}
	sub := func(s string) string {
		if eval != nil {
			s = expand(s, func(x string) (string, bool) { return eval(x, vars) })
		}
		for i := 0; i < 3; i++ {
			s = nucleiVar.ReplaceAllStringFunc(s, func(x string) string {
				k := strings.TrimSpace(x[2 : len(x)-2])
				if v, ok := vars[k]; ok {
					return v
				}
				switch k {
				case "BaseURL", "RootURL":
					return ""
				case "Hostname", "Host":
					return "blog.example.com"
				case "username":
					return "admin"
				case "password":
					return "admin123"
				case "sep":
					return "?"
				case "interactsh-url":
					return "c9x7k2.oast.example"
				}
				if strings.HasPrefix(k, "url_encode(") {
					return url.QueryEscape(strings.Trim(k[11:len(k)-1], `'"`))
				}
				if strings.HasPrefix(k, "md5(") {
					return "098f6bcd4621d373cade4e832627b4f6"
				}
				return "2wq8Zk31"
			})
		}
		return s
	}
	for _, p := range h.Path {
		method := h.Method
		if method == "" {
			method = "GET"
		}
		c := Case{Method: method, URI: sub(p), Headers: browserHeaders(1)}
		for k, v := range h.Headers {
			c.Headers = append(c.Headers, [2]string{k, sub(v)})
		}
		c.setBody([]byte(sub(h.Body)))
		paths = append(paths, c)
	}
	for _, r := range h.Raw {
		r = strings.ReplaceAll(sub(r), "\r\n", "\n")
		r = strings.TrimLeft(r, "\n")
		for strings.HasPrefix(r, "@") { // notes to nuclei itself, such as @timeout: 30s
			_, r, _ = strings.Cut(r, "\n")
		}
		head, body, _ := strings.Cut(r, "\n\n")
		ls := strings.Split(head, "\n")
		a, z := strings.IndexByte(ls[0], ' '), strings.LastIndex(ls[0], " HTTP/")
		if a < 0 || z <= a {
			continue
		}
		c := Case{Method: ls[0][:a], URI: strings.TrimSpace(ls[0][a:z])}
		if !strings.HasPrefix(c.URI, "/") && !strings.Contains(c.URI, "://") {
			c.URI = "/" + c.URI
		}
		for _, l := range ls[1:] {
			if k, v, ok := strings.Cut(l, ":"); ok && !strings.ContainsAny(k, " \t") {
				c.Headers = append(c.Headers, [2]string{k, strings.TrimSpace(v)})
			}
		}
		body = strings.TrimRight(body, "\n")
		if strings.Contains(head, "multipart/form-data") {
			body = strings.ReplaceAll(body, "\n", "\r\n") + "\r\n"
		}
		c.setBody([]byte(body))
		raw = append(raw, c)
	}
	return
}
