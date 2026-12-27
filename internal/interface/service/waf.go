package service

import (
	"net/http"

	"github.com/jahrulnr/go-waf/internal/waf"
)

// Request is what the legacy engine matches against.
type Request struct {
	IP      string
	Path    string
	Headers map[string]string
	Body    []byte
}

type Response struct {
	StatusCode int
	Body       []byte
}

// Keywords is the content of config/keywords.yml.
type Keywords struct {
	CommandInjectionKeywords []string        `yaml:"command_injection"`
	PathTraversalKeywords    []string        `yaml:"path_traversal"`
	SensitivePathKeywords    []string        `yaml:"sensitive_paths"`
	KnownWebshellKeywords    []string        `yaml:"known_webshells"`
	ScannerUserAgentKeywords []string        `yaml:"scanner_user_agents"`
	BlockedWords             []string        `yaml:"blocked_words"`
	Exceptions               []waf.Exception `yaml:"exceptions"`
	Rules                    []waf.Rule      `yaml:"rules"`
}

type WAFInterface interface {
	// BodyLimit is how many bytes of a request body Inspect wants to see.
	// 0 means that bodies are not inspected.
	BodyLimit() int64
	// Inspect returns nil when the request may pass.
	Inspect(r *http.Request, body []byte, clientIP string) *Response
	// Admin serves the dashboard and its API.
	Admin(token string) http.Handler
	// Close saves what was learned.
	Close()
}
