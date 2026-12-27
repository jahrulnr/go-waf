// Package detect finds attack patterns in the parts of an HTTP request. It
// scores every part on its own and knows nothing about a particular site;
// package learn adds what a site's own traffic teaches.
package detect

// Zone says which part of a request a value comes from.
type Zone uint8

const (
	ZonePath Zone = iota
	ZoneQuery
	ZoneBody
	ZoneCookie
	ZoneHeader
	ZoneFile
	ZoneRaw // a body in a format that is not split into fields
)

var zoneNames = [...]string{"path", "query", "body", "cookie", "header", "file", "raw"}

func (z Zone) String() string { return zoneNames[z] }

// ParseZone is the inverse of String. ok is false for an unknown name.
func ParseZone(s string) (z Zone, ok bool) {
	for i, n := range zoneNames {
		if n == s {
			return Zone(i), true
		}
	}
	return 0, false
}

// Field is one named value of a request, with the transport encoding (URL,
// JSON, multipart) already removed once.
type Field struct {
	Zone  Zone
	Name  string
	Value string
}

// Group is a family of attacks. Exceptions are given per group.
type Group string

const (
	SQLi      Group = "sqli"
	XSS       Group = "xss"
	Command   Group = "command"
	Traversal Group = "traversal"
	Code      Group = "code"     // PHP, templates, serialized objects
	Protocol  Group = "protocol" // header and encoding tricks
	XML       Group = "xml"
	Injection Group = "injection" // NoSQL, LDAP, mail, log4shell, shellshock
	Upload    Group = "upload"
	Probe     Group = "probe"  // sensitive files, webshells, scanners
	Custom    Group = "custom" // words the admin added to keywords.yml
	Model     Group = "model"  // the trained classifier alone
	Unusual   Group = "unusual"
	Shape     Group = "shape" // forms that no browser sends, see package shape
)

// Groups lists all families.
var Groups = []Group{SQLi, XSS, Command, Traversal, Code, Protocol, XML, Injection, Upload, Probe, Custom, Model, Unusual, Shape}

// Hit is one reason why a field looks like an attack.
type Hit struct {
	Rule   string
	Group  Group
	Points int
	// Hard marks an unmistakable attack. Learning never excuses a hard hit by
	// itself; only the admin can.
	Hard bool
}
