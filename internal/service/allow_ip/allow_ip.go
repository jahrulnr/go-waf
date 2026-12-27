package service_allow_ip

import (
	"net/netip"
	"strings"

	"github.com/jahrulnr/go-waf/config"
	"github.com/jahrulnr/go-waf/internal/interface/service"
)

type AllowIP struct {
	prefixes []netip.Prefix
}

func NewAllowIP(config *config.Config) service.AllowIPInterface {
	s := &AllowIP{}
	s.loadIPs(config.CACHE_REMOVE_ALLOW_IP)

	return s
}

func (s *AllowIP) loadIPs(ipv4s string) {
	// List of IP prefixes to parse
	ips := strings.Split(ipv4s, ",")

	// Parse the IP prefixes and store them in the struct
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if !strings.Contains(ip, "/") {
			addr := netip.MustParseAddr(ip)
			s.prefixes = append(s.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		s.prefixes = append(s.prefixes, netip.MustParsePrefix(ip))
	}
}

func (s *AllowIP) Check(ipv4 string) bool {
	ip, err := netip.ParseAddr(ipv4)
	if err != nil {
		return false
	}

	// Check if the IP is contained in any of the prefixes
	for _, prefix := range s.prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}

	return false
}
