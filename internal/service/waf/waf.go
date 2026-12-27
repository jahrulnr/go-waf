package service_waf

import (
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
	"github.com/jahrulnr/go-waf/internal/waf"
	"github.com/jahrulnr/go-waf/internal/waf/admin"
	"github.com/jahrulnr/go-waf/internal/waf/learn"
	"github.com/jahrulnr/go-waf/internal/waf/shape"
	"github.com/jahrulnr/go-waf/pkg/logger"
	"gopkg.in/yaml.v2"
)

// WAFService scores requests and learns from them. See docs/waf.md.
type WAFService struct {
	engine     *waf.Engine
	info       admin.Info
	events     admin.Events
	store      *learn.Store
	bodyLimit  int64
	detectOnly bool
	trusted    []netip.Prefix
	done       chan struct{}
	closing    sync.Once
}

// reloadEvery is how long an edit of keywords.yml takes to work.
var reloadEvery = 5 * time.Second

func NewWAFService(config *config.Config, keywordsFile string) service.WAFInterface {
	seen := stamp(keywordsFile) // before it is read, so no edit is missed
	keywords := loadKeywords(keywordsFile)
	if strings.EqualFold(config.WAF_ENGINE, "legacy") {
		return newLegacy(config, keywords)
	}

	info := admin.Info{Engine: "score", Mode: "block", Threshold: config.WAF_SCORE_THRESHOLD, Headers: config.WAF_PROTECT_HEADER, Body: config.WAF_PROTECT_BODY}
	if strings.EqualFold(config.WAF_MODE, "detect") {
		info.Mode = "detect"
	}
	s := &WAFService{info: info, detectOnly: strings.EqualFold(config.WAF_MODE, "detect"), trusted: parsePrefixes(config.WAF_TRUSTED_IPS), done: make(chan struct{})}
	if config.WAF_PROTECT_BODY || config.WAF_PROTECT_PHP {
		s.bodyLimit = max(config.WAF_BODY_LIMIT, 4096)
	}
	switch mode := learn.Mode(strings.ToLower(config.WAF_LEARN)); mode {
	case learn.Auto, learn.Suggest:
		if dir := filepath.Dir(config.WAF_LEARN_FILE); config.WAF_LEARN_FILE != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				logger.Logger("WAF learning cannot be saved", err).Warn()
			}
		}
		store, err := learn.Open(learn.Config{
			Mode: mode, File: config.WAF_LEARN_FILE, MinSources: config.WAF_LEARN_MIN_SOURCES,
			MinAge: time.Duration(config.WAF_LEARN_MIN_HOURS) * time.Hour,
			Log:    func(event string, detail ...any) { logger.Logger(append([]any{event}, detail...)...).Warn() },
		})
		if err != nil {
			logger.Logger("WAF learning starts from zero", err).Warn()
		}
		s.store = store
	}
	s.engine = waf.New(words(keywords), config.WAF_SCORE_THRESHOLD, config.WAF_PROTECT_HEADER, s.store)
	s.engine.Body, s.engine.Shape = config.WAF_PROTECT_BODY, config.WAF_PROTECT_PHP
	go s.watch(keywordsFile, seen, reloadEvery)
	return s
}

// shipped are the command and traversal entries that go-waf itself had in
// keywords.yml. Single words like "cmd" and "|" stopped ordinary visitors; the
// scoring rules replace them. Entries an admin added are kept as they are.
var shipped = map[string]bool{
	"&&": true, "||": true, "|": true, "`": true, "exec": true, "system": true, "cmd": true, "shell": true, "bash": true,
	"../": true, `..\`: true, "..%2f": true, "..%5c": true, "%2e%2e%2f": true, "%2e%2e%5c": true, "%3cscript%3e": true,
}

func words(k service.Keywords) waf.Words {
	w := waf.Words{SensitivePaths: k.SensitivePathKeywords, Webshells: k.KnownWebshellKeywords, Scanners: k.ScannerUserAgentKeywords,
		Custom: append([]string{}, k.BlockedWords...), Exceptions: k.Exceptions, Rules: k.Rules}
	for _, list := range [][]string{k.CommandInjectionKeywords, k.PathTraversalKeywords} {
		for _, x := range list {
			if !shipped[strings.ToLower(x)] {
				w.Custom = append(w.Custom, x)
			}
		}
	}
	return w
}

func loadKeywords(filename string) service.Keywords {
	keywords, err := readKeywords(filename)
	if errors.As(err, &badRule{}) {
		logger.Logger("WAF starts without the faulty rules", err).Error() // better than no site at all
	} else if err != nil {
		log.Fatalf("error reading keywords file: %v", err)
	}
	return keywords
}

type badRule struct{ error }

func readKeywords(filename string) (keywords service.Keywords, err error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return keywords, err
	}
	if err = yaml.Unmarshal(data, &keywords); err != nil {
		return keywords, err
	}
	good := keywords.Rules[:0]
	for _, r := range keywords.Rules {
		if e := r.Compile(); e != nil {
			err = badRule{e}
			continue
		}
		good = append(good, r)
	}
	keywords.Rules = good
	return keywords, err
}

// stamp changes when a file does.
func stamp(filename string) string {
	i, err := os.Stat(filename)
	if err != nil {
		return ""
	}
	return i.ModTime().String() + strconv.FormatInt(i.Size(), 10)
}

// watch reads the file again when it changes. A file with a mistake changes
// nothing: the rules that worked stay.
func (s *WAFService) watch(filename, seen string, every time.Duration) {
	for {
		select {
		case <-s.done:
			return
		case <-time.After(every):
		}
		now := stamp(filename)
		if now == "" || now == seen {
			continue
		}
		seen = now
		k, err := readKeywords(filename)
		if err != nil {
			logger.Logger("WAF rules not reloaded, the old ones stay", err).Error()
			continue
		}
		if len(k.SensitivePathKeywords)+len(k.ScannerUserAgentKeywords)+len(k.BlockedWords)+len(k.Rules) == 0 {
			logger.Logger("WAF rules not reloaded: the file is empty").Error() // an editor may still be writing
			continue
		}
		s.engine.SetWords(words(k))
		logger.Logger("WAF rules reloaded", filename, len(k.Rules), "own rules").Info()
	}
}

func parsePrefixes(list string) (out []netip.Prefix) {
	for _, s := range strings.Split(list, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			log.Printf("[Warn] config: WAF_TRUSTED_IPS: %q is not an address", s)
		}
	}
	return
}

// Admin serves the dashboard and its API.
func (s *WAFService) Admin(token string) http.Handler {
	return admin.Handler(s.info, s.store, &s.events, token)
}

func (s *WAFService) BodyLimit() int64 { return s.bodyLimit }

func (s *WAFService) Inspect(r *http.Request, body []byte, clientIP string) *service.Response {
	res := s.judge(s.engine.Check(r, body), r, clientIP)
	if res == nil && s.engine.Shape && r.Body != nil && int64(len(body)) >= s.bodyLimit {
		// The rest of a large body is checked on its way to the backend.
		r.Body = shape.Guard(r.Body, r.Header.Get("Content-Type"), func(p *shape.Problem) bool {
			return s.judge(s.engine.CheckLate(r, p), r, clientIP) != nil
		})
	}
	return res
}

// judge learns from a verdict, logs it and makes the answer.
func (s *WAFService) judge(v waf.Verdict, r *http.Request, clientIP string) *service.Response {
	stop := v.Block && !s.detectOnly
	if s.store != nil {
		ip, _ := netip.ParseAddr(clientIP)
		trusted := false
		for _, p := range s.trusted {
			trusted = trusted || p.Contains(ip.Unmap())
		}
		s.engine.Learn(&v, s.store.Source(ip), trusted, v.Block)
	}
	if !v.Block {
		return nil
	}
	hard := false
	rules := make([]string, 0, len(v.Hits))
	for _, h := range v.Hits {
		rules = append(rules, h.Rule)
		hard = hard || h.Hard
	}
	event := "WAF block"
	if s.detectOnly {
		event = "WAF would block"
	}
	field := v.Field.Zone.String() + ":" + v.Field.Name
	s.events.Add(admin.Event{Time: time.Now().Unix(), Ref: v.Field.ID(), IP: clientIP, Method: r.Method, Path: v.Field.Path,
		Field: field, Rules: rules, Score: v.Score, Value: v.Mask, Blocked: stop})
	logger.Logger(event, map[string]any{"ref": v.Field.ID(), "score": v.Score, "rules": rules, "ip": clientIP, "method": r.Method,
		"path": r.URL.Path, "field": field, "value": v.Mask}).Warn()
	if !stop {
		return nil
	}
	text := "Threat Detected"
	if !hard {
		// The admin can look this up: go-waf waf approve <ref>
		text += "\nRef: " + v.Field.ID()
	}
	return &service.Response{StatusCode: http.StatusForbidden, Body: []byte(text)}
}

// Close saves what was learned.
func (s *WAFService) Close() {
	s.closing.Do(func() { close(s.done) })
	if s.store != nil {
		s.store.Close()
	}
}
