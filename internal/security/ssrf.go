package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

var (
	ErrPrivateIPBlocked = errors.New("connection to private/internal IP address is blocked")
	ErrInvalidScheme    = errors.New("only HTTPS scheme is allowed for external webhooks")
	ErrDisallowedHost   = errors.New("target host is not in the allowed webhook domain whitelist")
)

// blockedNetworks are not on the public internet, or lead back into a private network.
var blockedNetworks = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",       // Current network
		"10.0.0.0/8",      // RFC1918
		"100.64.0.0/10",   // Carrier-grade NAT
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local and cloud metadata
		"172.16.0.0/12",   // RFC1918
		"192.0.0.0/24",    // Protocol assignments
		"192.0.2.0/24",    // Documentation
		"192.168.0.0/16",  // RFC1918
		"198.18.0.0/15",   // Benchmark testing
		"198.51.100.0/24", // Documentation
		"203.0.113.0/24",  // Documentation
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved and broadcast
		"::/96",           // Unspecified, loopback and old IPv4-compatible addresses
		"64:ff9b::/96",    // NAT64, which reaches IPv4 addresses
		"64:ff9b:1::/48",  // Local NAT64
		"100::/64",        // Discard
		"2001::/23",       // Protocol assignments, including Teredo
		"2001:db8::/32",   // Documentation
		"2002::/16",       // 6to4, which reaches IPv4 addresses
		"fc00::/7",        // Unique local
		"fe80::/10",       // Link-local
		"fec0::/10",       // Old site-local
		"ff00::/8",        // Multicast
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, cidr := range cidrs {
		out = append(out, netip.MustParsePrefix(cidr))
	}
	return out
}()

// IsPrivateIP reports whether an address must not be contacted on behalf of a caller.
func IsPrivateIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, block := range blockedNetworks {
		if block.Contains(addr) {
			return true
		}
	}
	return false
}

// SafeDialControl prevents connections to private or loopback IPs (SSRF protection).
func SafeDialControl() func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}

		if IsPrivateIP(net.ParseIP(host)) {
			return ErrPrivateIPBlocked
		}
		return nil
	}
}

// NewSafeHTTPClient creates an HTTP client protected against SSRF and open redirect attacks.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	netDialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   SafeDialControl(),
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}

			for _, ip := range ips {
				if IsPrivateIP(ip.IP) {
					return nil, fmt.Errorf("%w: %s (%s)", ErrPrivateIPBlocked, host, ip.IP)
				}
			}

			if len(ips) == 0 {
				return nil, fmt.Errorf("no address found for %s", host)
			}

			return netDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          50,
		IdleConnTimeout:       60 * time.Second,
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		// Block automated open redirects to internal targets
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidateDiscordWebhookURL ensures the webhook URL is a valid, secure Discord webhook.
func ValidateDiscordWebhookURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}

	if u.Scheme != "https" {
		return ErrInvalidScheme
	}

	host := strings.ToLower(u.Hostname())
	if host != "discord.com" && host != "discordapp.com" && !strings.HasSuffix(host, ".discord.com") {
		return fmt.Errorf("%w: %s", ErrDisallowedHost, host)
	}

	if !strings.HasPrefix(u.Path, "/api/webhooks/") {
		return errors.New("invalid discord webhook path")
	}

	return nil
}

// ValidateTelegramBotToken ensures token format is valid.
func ValidateTelegramBotToken(token string) bool {
	// Telegram bot tokens are formatted like 123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ
	parts := strings.Split(token, ":")
	return len(parts) == 2 && len(parts[0]) > 0 && len(parts[1]) > 10
}

// WithoutURL drops the address from an HTTP client error, for use where the address
// holds a key or token.
func WithoutURL(err error) error {
	for {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) || urlErr.Err == nil {
			return err
		}
		err = urlErr.Err
	}
}
