package waf

import (
	"net/http"
	"path"
	"strings"

	"github.com/jahrulnr/go-waf/internal/waf/detect"
)

// WordPress admins write HTML, CSS and code for a living. These are the
// fields where they do it, taken from WordPress core. The request must carry a
// log-in: without a valid one WordPress refuses these addresses anyway, so the
// relaxed check opens nothing to strangers.
var wpContent = map[string]bool{
	"content": true, "content.raw": true, "excerpt": true, "excerpt.raw": true, "title": true, "title.raw": true,
	"post_title": true, "post_content": true, "newcontent": true, "comment_content": true, "description": true, "html": true,
	"blogdescription": true, "blogname": true, "customized": true, "custom_css": true, "post_name": true, "tax_input[post_tag]": true,
	"widget-text": true, "sidebar-content": true, "caption": true, "alt_text": true, "post_excerpt": true, "_content": true, "css": true,
}

// wpActions are the actions of admin-ajax.php with such fields. WordPress runs
// them only after a log-in, while plugins also open their own actions to
// strangers.
var wpActions = map[string]bool{
	"inline-save": true, "inline-save-tax": true, "add-tag": true, "save-widget": true, "update-widget": true, "customize_save": true,
	"heartbeat": true, "add-menu-item": true, "save-attachment": true, "save-attachment-compat": true, "edit-comment": true,
	"replyto-comment": true, "sample-permalink": true, "send-attachment-to-editor": true, "parse-embed": true, "parse-media-shortcode": true,
	"edit-theme-plugin-file": true, "elementor_ajax": true,
}

// AuthorRequest tells whether this is a page of WordPress on which a logged-in
// author works. The cookie alone proves nothing, so the address must be one
// that WordPress itself keeps closed without a valid log-in.
func AuthorRequest(q *Request) bool {
	if !q.Login || q.Method != http.MethodPost && q.Method != http.MethodPut && q.Method != http.MethodPatch {
		return false
	}
	address := path.Clean(q.Path)
	before, page, admin := strings.Cut(address, "/wp-admin/")
	if !admin {
		var api bool
		if before, page, api = strings.Cut(address, "/wp-json/"); !api {
			return false
		}
	}
	if strings.Contains(strings.TrimSuffix(before, "/index.php"), ".php") || strings.Contains(page, ".php/") || q.rest.Len() > 0 {
		return false // another script with a path behind it, or too many fields to be sure
	}
	ajax := strings.HasSuffix(page, "admin-ajax.php")
	if admin && strings.HasSuffix(page, "admin-post.php") || !admin && !strings.HasPrefix(page, "wp/v2/") && !strings.HasPrefix(page, "batch/") {
		return false
	}
	known := !ajax
	for i := range q.Fields {
		f := &q.Fields[i]
		if f.Zone != detect.ZoneQuery && f.Zone != detect.ZoneBody {
			continue
		}
		// PHP reads " rest.route" as rest_route.
		name := strings.TrimLeft(strings.NewReplacer(".", "_", "[", "_").Replace(f.Name), "_")
		switch {
		case name == "rest_route": // leads to another address
			return false
		case name == "action" && ajax:
			if known = wpActions[f.Value]; !known {
				return false
			}
		case strings.HasSuffix(f.Name, ".path") && strings.HasPrefix(page, "batch/") && !strings.HasPrefix(f.Value, "/wp/v2/"):
			return false
		}
	}
	return known
}

// IsContentField tells whether the author of a WordPress site is expected to
// write markup and code in this field of an AuthorRequest.
func IsContentField(f *detect.Field) bool {
	if f.Zone != detect.ZoneBody {
		return false
	}
	n := f.Name
	if wpContent[n] {
		return true
	}
	// customized.custom_css[theme], widget-text[2][text], requests[].body.content
	return strings.HasPrefix(n, "customized.") || strings.HasPrefix(n, "widget-") || strings.HasPrefix(n, "elementor") ||
		strings.HasSuffix(n, ".content") || strings.HasSuffix(n, ".title") || strings.HasPrefix(n, "wpcf7-") || strings.HasPrefix(n, "menu-item-")
}
