package service_allow_ip

import (
	"testing"

	"github.com/jahrulnr/go-waf/config"
)

func TestCheck(t *testing.T) {
	s := NewAllowIP(&config.Config{CACHE_REMOVE_ALLOW_IP: "127.0.0.1, ::1,10.0.0.0/8,2001:db8::7,"})
	for ip, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.2.3.4": true, "2001:db8::7": true,
		"127.0.0.2": false, "::2": false, "2001:db8::8": false, "11.0.0.1": false, "": false, "x": false,
	} {
		if got := s.Check(ip); got != want {
			t.Errorf("Check(%q) = %v, want %v", ip, got, want)
		}
	}
}
