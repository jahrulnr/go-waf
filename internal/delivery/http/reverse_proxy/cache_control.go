package http_reverseproxy_handler

import "strings"

func isExternallyCacheable(cacheControl string) bool {
	public, age, shared := false, "", ""
	for _, part := range strings.Split(strings.ToLower(cacheControl), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		value = strings.Trim(value, `"`)
		switch name {
		case "no-store", "no-cache", "private":
			return false
		case "public":
			public = true
		case "max-age":
			age = value
		case "s-maxage":
			shared = value
		}
	}
	if shared != "" {
		age = shared
	}
	return age != "0" && (public || age != "")
}
