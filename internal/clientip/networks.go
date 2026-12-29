package clientip

import (
	"fmt"
	"net/netip"
	"strings"
)

// PrivateNetworks is the default set of trusted proxies: loopback and the private ranges
// Docker networks use. The API's ports are only reachable from there in production.
var PrivateNetworks = mustParse(
	"127.0.0.0/8", "::1/128",
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
)

// cloudflare lists the networks Cloudflare connects from (https://www.cloudflare.com/ips/).
var cloudflare = mustParse(
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)

// ParseNetworks reads a comma-separated list of CIDR blocks.
func ParseNetworks(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("invalid network %q: %w", item, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func mustParse(blocks ...string) []netip.Prefix {
	out, err := ParseNetworks(strings.Join(blocks, ","))
	if err != nil {
		panic(err)
	}
	return out
}
