package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/jahrulnr/go-waf/internal/waf/learn"
)

const usage = `usage: go-waf waf <command> [--json]

  status                what the WAF does and how far learning is
  list [state]          suspicious fields: pending (default), auto, approved, rejected,
                        watched (never stopped so far) or all
  events                the last stopped requests
  approve <ref>...      this input is normal here: stop blocking it
  reject <ref>...       never excuse this by itself, and undo an exception
  reset <ref>...        forget it and learn again

<ref> is the code on the "Threat Detected" page and in the log.
`

// plain removes what could control the terminal: visitors choose these names.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

// CLI runs "go-waf waf ...". It talks to the running go-waf over its socket
// and returns the exit code.
func CLI(socket string, args []string, out, errOut io.Writer) int {
	asJSON := false
	var words []string
	for _, a := range args {
		if a == "--json" || a == "-json" {
			asJSON = true
		} else {
			words = append(words, a)
		}
	}
	if len(words) == 0 || words[0] == "help" || words[0] == "-h" || words[0] == "--help" {
		fmt.Fprint(out, usage)
		return 0
	}
	c := &http.Client{Timeout: 35 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
		}}}
	call := func(method, path string, v any) error {
		req, err := http.NewRequest(method, "http://go-waf"+path, nil)
		if err != nil {
			return err
		}
		resp, err := c.Do(req)
		if err != nil {
			var op *net.OpError
			if errors.As(err, &op) {
				return fmt.Errorf("cannot reach go-waf at %s. Is it running, with the same WAF_ADMIN_SOCKET and from the same folder? (%v)", socket, op.Err)
			}
			return err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			var e struct{ Error string }
			json.Unmarshal(b, &e)
			return fmt.Errorf("%s (%s)", e.Error, resp.Status)
		}
		if asJSON {
			out.Write(b)
		}
		return json.Unmarshal(b, v)
	}
	fail := func(err error) int {
		fmt.Fprintln(errOut, "go-waf:", err)
		return 1
	}
	when := func(t int64) string {
		if t == 0 {
			return "-"
		}
		return time.Unix(t, 0).Format("2006-01-02 15:04")
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	defer tw.Flush()

	switch words[0] {
	case "status":
		var s Status
		if err := call("GET", "/api/status", &s); err != nil {
			return fail(err)
		}
		if asJSON {
			return 0
		}
		on := map[bool]string{true: "on", false: "off"}
		fmt.Fprintf(tw, "mode\t%s (engine %s, stops at %d points)\n", s.Mode, s.Engine, s.Threshold)
		fmt.Fprintf(tw, "inspects\theaders %s, bodies %s\n", on[s.Headers], on[s.Body])
		if s.Learn == nil {
			fmt.Fprintf(tw, "learning\toff\n")
			return 0
		}
		l := s.Learn
		fmt.Fprintf(tw, "learning\t%s, since %s\n", l.Mode, when(l.Started))
		fmt.Fprintf(tw, "requests\t%d, %d suspicious enough to stop\n", l.Requests, l.Blocked)
		fmt.Fprintf(tw, "fields\t%d seen, %d with a known shape\n", l.Profiles, l.Mature)
		fmt.Fprintf(tw, "exceptions\t%d active, %d waiting\n", l.Excused, l.Pending)
		if l.Dropped > 0 {
			fmt.Fprintf(tw, "not learned\t%d requests came faster than they could be learned\n", l.Dropped)
		}
	case "list":
		state := "pending"
		if len(words) > 1 {
			state = words[1]
		}
		var f Findings
		if err := call("GET", "/api/findings?limit=500&state="+state, &f); err != nil {
			return fail(err)
		}
		if asJSON {
			return 0
		}
		if f.Total == 0 {
			fmt.Fprintf(tw, "nothing in state %q\n", state)
			return 0
		}
		fmt.Fprintln(tw, "REF\tSTATE\tFIELD\tLOOKS LIKE\tSTOPPED\tCLIENTS\tNOTE")
		for _, x := range f.Items {
			var g []string
			for _, r := range x.Groups {
				g = append(g, string(r.Group))
			}
			fmt.Fprintf(tw, "%s\t%s\t%s %s:%s\t%s\t%d\t%d normal, %d other\t%s\n", x.ID, x.State, plain(x.Path), x.Zone, plain(x.Name), strings.Join(g, ","), x.Blocked, x.Sources, x.Suspects, x.Missing)
		}
		if f.Total > len(f.Items) {
			fmt.Fprintf(tw, "... and %d more\n", f.Total-len(f.Items))
		}
	case "events":
		var e struct{ Items []Event }
		if err := call("GET", "/api/events", &e); err != nil {
			return fail(err)
		}
		if asJSON {
			return 0
		}
		if len(e.Items) == 0 {
			fmt.Fprintln(tw, "nothing was stopped since the start")
			return 0
		}
		fmt.Fprintln(tw, "TIME\tREF\tCLIENT\tREQUEST\tFIELD\tPOINTS\tRULES")
		for _, x := range e.Items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s %q\t%s\t%d\t%s\n", when(x.Time), x.Ref, x.IP, plain(x.Method), x.Path, plain(x.Field), x.Score, strings.Join(x.Rules, ","))
		}
	case "approve", "reject", "reset":
		if len(words) < 2 {
			fmt.Fprint(errOut, usage)
			return 2
		}
		for _, id := range words[1:] {
			var f learn.Finding
			if err := call("POST", "/api/findings/"+id+"/"+words[0], &f); err != nil {
				return fail(fmt.Errorf("%s: %w", id, err))
			}
			if !asJSON {
				fmt.Fprintf(tw, "%s\t%s %s:%s\t%s\n", id, plain(f.Path), f.Zone, plain(f.Name), map[string]string{"approve": "approved", "reject": "rejected", "reset": "forgotten"}[words[0]])
			}
		}
	default:
		fmt.Fprint(errOut, usage)
		return 2
	}
	return 0
}
