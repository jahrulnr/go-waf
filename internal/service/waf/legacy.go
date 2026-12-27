package service_waf

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/corazawaf/libinjection-go"
	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	"github.com/jahrulnr/go-waf/internal/waf/admin"
	"github.com/jahrulnr/go-waf/pkg/logger"
)

// legacyService is the matcher of go-waf before scoring: one keyword anywhere
// means 403. It stays available as WAF_ENGINE=legacy.
type legacyService struct {
	config *config.Config
	events admin.Events

	commandInjectionKeywords []string
	pathTraversalKeywords    []string
	sensitivePathKeywords    []string
	knownWebshellKeywords    []string
	scannerUserAgentKeywords []string
}

func newLegacy(config *config.Config, keywords service.Keywords) service.WAFInterface {
	return &legacyService{
		config: config,

		commandInjectionKeywords: keywords.CommandInjectionKeywords,
		pathTraversalKeywords:    keywords.PathTraversalKeywords,
		sensitivePathKeywords:    keywords.SensitivePathKeywords,
		knownWebshellKeywords:    keywords.KnownWebshellKeywords,
		scannerUserAgentKeywords: keywords.ScannerUserAgentKeywords,
	}
}

// Admin serves the dashboard and its API.
func (w *legacyService) Admin(token string) http.Handler {
	return admin.Handler(admin.Info{Engine: "legacy", Mode: "block", Headers: w.config.WAF_PROTECT_HEADER, Body: w.config.WAF_PROTECT_BODY}, nil, &w.events, token)
}

func (w *legacyService) Close() {}

func (w *legacyService) BodyLimit() int64 {
	if w.config.WAF_PROTECT_BODY {
		return math.MaxInt64 - 1
	}
	return 0
}

func (w *legacyService) Inspect(r *http.Request, body []byte, clientIP string) *service.Response {
	request := &service.Request{IP: clientIP, Path: r.RequestURI, Headers: make(map[string]string, len(r.Header)+1), Body: body}
	for key, value := range r.Header {
		request.Headers[key] = value[0]
	}
	request.Headers["RequestURI"] = request.Path

	if (w.config.WAF_PROTECT_HEADER && w.DetectHeaderThreats(request)) ||
		(w.config.WAF_PROTECT_BODY && w.DetectBodyThreats(request)) {
		return &service.Response{StatusCode: http.StatusForbidden, Body: []byte("Threat Detected")}
	}
	return nil
}

func (w *legacyService) DetectHeaderThreats(request *service.Request) bool {
	if matched, rule := w.detectPathThreats(request.Path); matched {
		w.logThreat(request, "path", rule)
		return true
	}

	if ua := request.Headers["User-Agent"]; ua != "" {
		if matched, rule := matchKeywordFold(ua, w.scannerUserAgentKeywords); matched {
			w.logThreat(request, "scanner_user_agent", rule)
			return true
		}
	}

	for _, value := range request.Headers {
		if injection, _ := libinjection.IsSQLi(value); injection {
			w.logThreat(request, "sqli", valueSize(value))
			return true
		}
	}

	for _, value := range request.Headers {
		if libinjection.IsXSS(value) {
			w.logThreat(request, "xss", valueSize(value))
			return true
		}
	}

	for _, keywords := range [][]string{
		w.commandInjectionKeywords,
		w.pathTraversalKeywords,
		w.sensitivePathKeywords,
		w.knownWebshellKeywords,
	} {
		for _, value := range request.Headers {
			if matched, rule := matchKeyword(value, keywords); matched {
				w.logThreat(request, "keyword", rule)
				return true
			}
		}
	}

	return false
}

func (w *legacyService) DetectBodyThreats(request *service.Request) bool {
	body := string(request.Body)

	if injection, _ := libinjection.IsSQLi(body); injection {
		w.logThreat(request, "sqli_body", valueSize(body))
		return true
	}

	if libinjection.IsXSS(body) {
		w.logThreat(request, "xss_body", valueSize(body))
		return true
	}

	for _, keywords := range [][]string{
		w.commandInjectionKeywords,
		w.pathTraversalKeywords,
		w.sensitivePathKeywords,
		w.knownWebshellKeywords,
	} {
		if matched, rule := matchKeyword(body, keywords); matched {
			w.logThreat(request, "keyword_body", rule)
			return true
		}
	}

	return false
}

func (w *legacyService) detectPathThreats(path string) (bool, string) {
	if matched, rule := matchKeywordFold(path, w.sensitivePathKeywords); matched {
		return true, rule
	}

	if matched, rule := matchKeywordFold(path, w.knownWebshellKeywords); matched {
		return true, rule
	}

	return false, ""
}

func matchKeyword(text string, patterns []string) (bool, string) {
	for _, pattern := range patterns {
		if pattern != "" && strings.Contains(text, pattern) {
			return true, pattern
		}
	}

	return false, ""
}

func matchKeywordFold(text string, patterns []string) (bool, string) {
	lowerText := strings.ToLower(text)
	for _, pattern := range patterns {
		if pattern != "" && strings.Contains(lowerText, strings.ToLower(pattern)) {
			return true, pattern
		}
	}

	return false, ""
}

// valueSize stands in for a matched value in the log: headers and bodies hold
// session cookies and passwords.
func valueSize(v string) string { return fmt.Sprintf("value of %d bytes", len(v)) }

func (w *legacyService) logThreat(request *service.Request, kind, detail string) {
	path, _, _ := strings.Cut(request.Path, "?")
	logger.Logger("WAF block", kind, request.IP, path, detail).Warn()
	w.events.Add(admin.Event{Time: time.Now().Unix(), IP: request.IP, Path: path, Field: kind, Rules: []string{detail}, Blocked: true})
}
