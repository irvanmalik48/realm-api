// Package clientip works out which client a request belongs to, so limits count each
// visitor instead of the proxy or the app server in front of them.
//
// The address comes from the first source that can be trusted:
//
//  1. X-Realm-Client-IP, when one of realm's own apps proves who it is.
//  2. CF-Connecting-IP, when the reverse proxy was reached from Cloudflare.
//  3. The last X-Forwarded-For entry, which the reverse proxy writes itself.
//  4. The address of the connection.
//
// Sources 2 and 3 count only when the connection comes from a trusted proxy network.
package clientip

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"strings"
)

// Header names. gRPC callers send the same names as lowercase metadata.
const (
	HeaderVisitor = "X-Realm-Client-IP"
	HeaderApp     = "X-Realm-Client-Auth"
)

// Client is the resolved origin of a request.
type Client struct {
	// Addr is the visitor when an app vouched for one, otherwise the nearest trusted hop.
	Addr netip.Addr
	// App is the client id of the realm app that made the call, or empty.
	App string
	// Vouched reports that App named the visitor behind the call.
	Vouched bool
}

// Key identifies the client in a limiter. An app that did not say who its visitor is
// gets a key of its own.
func (c Client) Key() string {
	if c.App != "" && !c.Vouched {
		return "app:" + c.App
	}
	return Prefix(c.Addr)
}

// String is the address as stored with contact messages and the like.
func (c Client) String() string {
	if !c.Addr.IsValid() {
		return ""
	}
	return c.Addr.String()
}

// Prefix groups IPv6 by /64, the smallest block a single customer is given, so rotating
// addresses inside one does not reset a limit.
func Prefix(addr netip.Addr) string {
	if !addr.IsValid() {
		return "unknown"
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return p.String()
}

// Apps checks the credentials of realm's own apps.
type Apps interface {
	VerifyApp(ctx context.Context, id, secret string) bool
}

// Resolver resolves clients. The zero value trusts no header.
type Resolver struct {
	apps    Apps
	proxies []netip.Prefix
}

// NewResolver trusts forwarding headers from the given proxy networks. apps may be nil.
func NewResolver(proxies []netip.Prefix, apps Apps) *Resolver {
	return &Resolver{proxies: proxies, apps: apps}
}

// Resolve reads the headers through get, which returns "" for a missing one.
func (r *Resolver) Resolve(ctx context.Context, peer netip.Addr, get func(string) string) Client {
	client := Client{Addr: r.edge(peer.Unmap(), get)}
	if r == nil || r.apps == nil {
		return client
	}
	header := get(HeaderApp)
	if header == "" {
		return client
	}
	// Incomplete credentials are passed on as well, so that the refusal is reported
	id, secret, ok := basicAuth(header)
	if !r.apps.VerifyApp(ctx, id, secret) || !ok {
		return client
	}
	return client.Vouch(id, get(HeaderVisitor))
}

// Vouch applies the visitor address named by an app that has already been authenticated.
func (c Client) Vouch(app, visitor string) Client {
	c.App = app
	if addr, ok := parse(visitor); ok {
		c.Addr, c.Vouched = addr, true
	}
	return c
}

func (r *Resolver) edge(peer netip.Addr, get func(string) string) netip.Addr {
	if r == nil || !contains(r.proxies, peer) {
		return peer
	}
	forwarded := get("X-Forwarded-For")
	if i := strings.LastIndexByte(forwarded, ','); i >= 0 {
		forwarded = forwarded[i+1:]
	}
	addr, ok := parse(forwarded)
	if !ok {
		return peer
	}
	if contains(cloudflare, addr) {
		if visitor, ok := parse(get("CF-Connecting-IP")); ok {
			return visitor
		}
	}
	return addr
}

// ParsePeer reads the address out of a "host:port" pair.
func ParsePeer(hostport string) netip.Addr {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	addr, _ := parse(host)
	return addr
}

func parse(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	addr = addr.WithZone("").Unmap()
	return addr, !addr.IsUnspecified()
}

func contains(networks []netip.Prefix, addr netip.Addr) bool {
	for _, n := range networks {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// AppID returns the client id in a HeaderApp value, without checking the secret.
func AppID(header string) string {
	id, _, _ := basicAuth(header)
	return id
}

func basicAuth(header string) (id, secret string, ok bool) {
	const scheme = "Basic "
	if len(header) < len(scheme) || len(header) > 1024 || !strings.EqualFold(header[:len(scheme)], scheme) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(header[len(scheme):])
	if err != nil {
		return "", "", false
	}
	id, secret, ok = strings.Cut(string(raw), ":")
	return id, secret, ok && id != "" && secret != ""
}

type contextKey struct{}

// NewContext attaches the client to ctx.
func NewContext(ctx context.Context, c Client) context.Context {
	return context.WithValue(ctx, contextKey{}, c)
}

// FromContext returns the client attached to ctx, if any.
func FromContext(ctx context.Context) (Client, bool) {
	c, ok := ctx.Value(contextKey{}).(Client)
	return c, ok
}

// SetLocal stores the client through a fiber-style Locals function. Request contexts look
// their values up there, so FromContext finds it in handlers, services and net/http code.
func SetLocal(locals func(key any, value ...any) any, c Client) {
	locals(contextKey{}, c)
}
