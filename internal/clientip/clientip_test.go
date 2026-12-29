package clientip

import (
	"context"
	"encoding/base64"
	"net/netip"
	"testing"
)

type fakeApps map[string]string

func (f fakeApps) VerifyApp(_ context.Context, id, secret string) bool {
	return f[id] == secret
}

func basic(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func TestResolve(t *testing.T) {
	r := NewResolver(PrivateNetworks, fakeApps{"hq": "s3cret"})
	const caddy, cf = "172.18.0.5", "162.158.10.1"
	good := basic("hq", "s3cret")

	cases := map[string]struct {
		peer    string
		headers map[string]string
		key     string
	}{
		"direct connection ignores headers": {
			"203.0.113.9", map[string]string{"X-Forwarded-For": "1.1.1.1", "CF-Connecting-IP": "2.2.2.2"}, "203.0.113.9"},
		"proxy without a forwarded address": {caddy, nil, caddy},
		"proxy reached directly ignores the cloudflare header": {
			caddy, map[string]string{"X-Forwarded-For": "203.0.113.9", "CF-Connecting-IP": "2.2.2.2"}, "203.0.113.9"},
		"only the last forwarded entry counts": {
			caddy, map[string]string{"X-Forwarded-For": "9.9.9.9, 203.0.113.9"}, "203.0.113.9"},
		"through cloudflare": {
			caddy, map[string]string{"X-Forwarded-For": cf, "CF-Connecting-IP": "198.51.100.7"}, "198.51.100.7"},
		"cloudflare address spoofed as an earlier entry": {
			caddy, map[string]string{"X-Forwarded-For": cf + ", 203.0.113.9", "CF-Connecting-IP": "2.2.2.2"}, "203.0.113.9"},
		"ipv6 grouped by 64": {
			caddy, map[string]string{"X-Forwarded-For": "2001:db8:1:2:aaaa::1"}, "2001:db8:1:2::/64"},
		"mapped ipv4": {caddy, map[string]string{"X-Forwarded-For": "::ffff:203.0.113.9"}, "203.0.113.9"},
		"app names its visitor": {
			caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderApp: good, HeaderVisitor: "198.51.100.7"}, "198.51.100.7"},
		"app without a visitor": {caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderApp: good}, "app:hq"},
		"app with a list": {
			caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderApp: good, HeaderVisitor: "1.1.1.1, 2.2.2.2"}, "app:hq"},
		"wrong secret": {
			caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderApp: basic("hq", "nope"), HeaderVisitor: "1.1.1.1"}, "3.3.3.3"},
		"unknown app": {
			caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderApp: basic("evil", ""), HeaderVisitor: "1.1.1.1"}, "3.3.3.3"},
		"visitor without credentials": {
			caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderVisitor: "1.1.1.1"}, "3.3.3.3"},
		"malformed credentials": {
			caddy, map[string]string{"X-Forwarded-For": "3.3.3.3", HeaderApp: "Basic !!!", HeaderVisitor: "1.1.1.1"}, "3.3.3.3"},
		"garbage address": {caddy, map[string]string{"X-Forwarded-For": "<script>"}, caddy},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := r.Resolve(context.Background(), netip.MustParseAddr(tc.peer), func(h string) string { return tc.headers[h] })
			if got.Key() != tc.key {
				t.Errorf("key %q, want %q", got.Key(), tc.key)
			}
		})
	}
}

func TestZeroResolverTrustsNothing(t *testing.T) {
	var r *Resolver
	got := r.Resolve(context.Background(), netip.MustParseAddr("10.0.0.1"), func(string) string { return "1.1.1.1" })
	if got.Key() != "10.0.0.1" {
		t.Errorf("key %q", got.Key())
	}
	if (Client{}).Key() != "unknown" {
		t.Error("an unresolved client needs a stable key")
	}
}

func TestParseNetworks(t *testing.T) {
	if got, err := ParseNetworks(" 10.0.0.0/8, ::1/128,"); err != nil || len(got) != 2 {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := ParseNetworks("10.0.0.1"); err == nil {
		t.Error("an address without a prefix length must be rejected")
	}
}
