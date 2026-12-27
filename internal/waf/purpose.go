package waf

import (
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

// The rules in package detect read a value without knowing what it is for. A
// quote means nothing in a comment and a lot in the name of a column. The
// checks here use the name of the field to catch the short values that attacks
// on plugins are made of.

func set(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

var (
	// People type sentences here, so nothing about their form is odd.
	prose = set("s", "q", "query", "search", "searchtext", "keyword", "keywords", "term", "terms", "text", "comment", "message", "msg", "body",
		"content", "title", "subject", "name", "description", "note", "notes", "caption", "excerpt", "label", "value", "answer", "question",
		"feedback", "review", "bio", "about", "details", "reason", "summary", "code", "sql", "sql_query", "css", "html", "markdown", "prev_sql_query")
	// The value becomes a piece of ORDER BY, which cannot be escaped.
	ordering = set("orderby", "order_by", "order-by", "ordercolumn", "order_column", "orderdir", "order_dir", "order_direction", "sortby", "sort_by",
		"sort-by", "sort_order", "sort_column", "sortcolumn", "sort_field", "sortfield", "sort_dir", "sort_direction", "sidx", "sord", "groupby", "group_by")
	callable = set("callback", "callable", "func", "function", "function_name", "method", "handler", "call", "validator", "validate", "sanitize", "filter")
	fileName = set("file_name", "filename", "file-name", "upload_name", "new_filename", "new_file_name", "target_name", "save_as", "dest_name")
	backPage = set("redirect", "redirect_to", "redirect_uri", "redirect_url", "return", "return_url", "returnto", "return_to", "next", "back", "back_url",
		"continue", "referer", "referrer", "_wp_http_referer", "siteurl", "home", "url_base", "current_url", "currenturl", "page_url", "origin",
		"ref", "goto", "callback_url")

	idName       = regexp.MustCompile(`(?:^|[_-])ids?$|[a-z](?:Id|ID)$`)
	brokenID     = regexp.MustCompile(`^-?\d+\s*(?:['"\\]|\)\s*\S)`)
	isNull       = regexp.MustCompile(`(?i)^\s*is\s+(?:not\s+)?null\b`)
	brokenColumn = regexp.MustCompile("^[A-Za-z_][\\w.-]{0,63}`['\")]*$")
	midClimb     = regexp.MustCompile(`^[\w.~%-]+(?:[/\\]+[\w.~%-]+)*?[/\\]+\.\.[/\\]+[\w./\\~%-]+$`)
	phpRunner    = regexp.MustCompile(`(?i)^(?:[\w,:.\\-]*[|:])?(?:shell_exec|passthru|proc_open|popen|pcntl_exec|system|exec|eval|assert|phpinfo|call_user_func(?:_array)?|create_function|file_put_contents)$`)
	script       = regexp.MustCompile(`(?i)^[^\r\n]{0,200}\.(?:php\d?|phtml|pht|phar|phps|jspx?|aspx?|ashx|cgi|shtml)\.?$`)
)

// lastName is the innermost part of a name: params[order_by] and
// data.list.order_by are both order_by.
func lastName(n string) string {
	n = strings.TrimRight(n, "[]")
	if i := strings.LastIndexAny(n, "[.]"); i >= 0 {
		n = n[i+1:]
	}
	return n
}

// purpose judges a value by what its field is for.
func purpose(r *http.Request, f *detect.Field, res *detect.Result) {
	if (f.Zone != detect.ZoneQuery && f.Zone != detect.ZoneBody) || len(f.Value) == 0 || len(f.Value) > 4096 || strings.HasPrefix(f.Name, "(") {
		return
	}
	hit := func(rule string, g detect.Group) {
		res.Hits = append(res.Hits[:len(res.Hits):len(res.Hits)], detect.Hit{Rule: rule, Group: g, Points: 5})
	}
	v, raw := f.Value, lastName(f.Name)
	name := strings.ToLower(raw)
	host := addressHost(v)
	if host != "" && strings.EqualFold(host, r.Host) {
		// The site's own address, as in redirect_to when it is opened by IP.
		kept := res.Hits[:0:0]
		for _, h := range res.Hits {
			if h.Rule != "path-remote" {
				kept = append(kept, h)
			}
		}
		if len(kept) == 1 && kept[0].Group == detect.Model {
			kept = nil
		}
		res.Hits = kept
	}
	if prose[name] {
		return
	}
	switch {
	case ordering[name] && (strings.ContainsAny(v, "'\"`;(") || strings.Contains(v, "/*") || strings.Contains(v, "--")):
		hit("sqli-in-order", detect.SQLi)
	case idName.MatchString(raw) && brokenID.MatchString(v):
		hit("sqli-in-id", detect.SQLi)
	case len(v) < 40 && isNull.MatchString(v):
		hit("sqli-operator", detect.SQLi)
	case strings.IndexByte(v, '`') > 0 && brokenColumn.MatchString(v):
		hit("sqli-in-column", detect.SQLi)
	}
	if strings.Contains(v, "..") && len(v) < 512 && midClimb.MatchString(v) {
		hit("path-detour", detect.Traversal)
	}
	if (callable[name] || strings.IndexByte(v, '|') >= 0) && phpRunner.MatchString(v) {
		hit("code-callback", detect.Code)
	}
	if fileName[name] && script.MatchString(v) {
		hit("upload-name", detect.Upload)
	}
	if !backPage[name] && host != "" && inside(hostname(host)) && !local(r.Host) {
		hit("ssrf-inward", detect.Injection)
	}
}

// addressHost is the host of a value that is a web address.
func addressHost(v string) string {
	if i := strings.Index(v, "://"); i < 2 || i > 8 {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil {
		return ""
	}
	return u.Host
}

func hostname(host string) string { return strings.ToLower((&url.URL{Host: host}).Hostname()) }

// inside tells whether a host is inside the server or its cloud: a visitor has
// no business there.
func inside(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "metadata.google.internal" || h == "metadata" {
		return true
	}
	if h != "" && strings.Trim(h, "0123456789") == "" || strings.HasPrefix(h, "0x") {
		return true // 2130706433 is another way to write 127.0.0.1
	}
	a, err := netip.ParseAddr(h)
	a = a.Unmap()
	return err == nil && (a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified())
}

// local tells whether the site itself is opened at a private address, as on a
// developer's machine, where such addresses are normal.
func local(host string) bool {
	h := hostname(host)
	if inside(h) || !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".test") {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Unmap().IsPrivate()
}
