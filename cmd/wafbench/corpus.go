package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Case is one HTTP request with a known label. Corpora are stored as JSON
// lines, gzip compressed when the file name ends in .gz.
type Case struct {
	ID      string      `json:"id"`
	Label   string      `json:"label"`  // "legit" or "attack"
	Source  string      `json:"source"` // where the request comes from
	Cat     string      `json:"cat"`    // traffic type or attack family
	Method  string      `json:"method"`
	URI     string      `json:"uri"`
	Headers [][2]string `json:"headers,omitempty"`
	Body    string      `json:"body,omitempty"`
	BodyB64 []byte      `json:"body_b64,omitempty"` // used when the body is not UTF-8
	Payload string      `json:"payload,omitempty"`  // the attack value, when known
}

func (c *Case) body() []byte {
	if len(c.BodyB64) > 0 {
		return c.BodyB64
	}
	return []byte(c.Body)
}

func (c *Case) setBody(b []byte) {
	c.Body, c.BodyB64 = "", nil
	if utf8.Valid(b) {
		c.Body = string(b)
	} else {
		c.BodyB64 = b
	}
}

func (c *Case) raw() []byte {
	var b bytes.Buffer
	body := c.body()
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", c.Method, c.URI)
	host := false
	for _, h := range c.Headers {
		if strings.EqualFold(h[0], "Content-Length") || strings.EqualFold(h[0], "Connection") || strings.EqualFold(h[0], "Transfer-Encoding") {
			continue
		}
		host = host || strings.EqualFold(h[0], "Host")
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	if !host {
		b.WriteString("Host: blog.example.com\r\n")
	}
	if len(body) > 0 || c.Method == http.MethodPost || c.Method == http.MethodPut {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}

// request parses the raw bytes the way net/http's server does, so a request
// that a real server would reject is reported as an error here too.
func (c *Case) request() (*http.Request, error) {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(c.raw())))
	if err != nil {
		return nil, err
	}
	r.RemoteAddr = "203.0.113.9:4711"
	return r, nil
}

func readCases(patterns ...string) ([]Case, error) {
	var out []Case
	for _, p := range patterns {
		files, err := filepath.Glob(p)
		if err != nil {
			return nil, err
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("no corpus file matches %s", p)
		}
		for _, f := range files {
			cs, err := readCaseFile(f)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			out = append(out, cs...)
		}
	}
	return out, nil
}

func readCaseFile(name string) ([]Case, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	var out []Case
	dec := json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	for {
		var c Case
		if err := dec.Decode(&c); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

func writeCases(name string, cases []Case) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	defer f.Close()
	var w io.Writer = f
	if strings.HasSuffix(name, ".gz") {
		gz, _ := gzip.NewWriterLevel(f, gzip.BestCompression)
		defer gz.Close()
		w = gz
	}
	bw := bufio.NewWriter(w)
	defer bw.Flush()
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	for i := range cases {
		if cases[i].ID == "" {
			cases[i].ID = fmt.Sprintf("%s-%05d", cases[i].Source, i)
		}
		if err := enc.Encode(&cases[i]); err != nil {
			return err
		}
	}
	return nil
}

func hash32(s string) uint32 {
	h := fnv.New32a()
	io.WriteString(h, s)
	return h.Sum32()
}
