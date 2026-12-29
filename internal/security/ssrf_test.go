package security

import (
	"net"
	"testing"
)

// TestAddressFilter covers the ranges that lead somewhere private under another name.
func TestAddressFilter(t *testing.T) {
	for _, ip := range []string{
		"0.0.0.0", "0.1.2.3", "100.64.0.1", "127.9.9.9", "169.254.169.254", "172.31.0.1", "192.0.0.192", "198.19.0.1",
		"224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "::127.0.0.1",
		"64:ff9b::a9fe:a9fe", "2002:a00:1::", "2001:0:4136:e378::1", "fd00::1", "fe80::1", "ff02::1",
	} {
		if !IsPrivateIP(net.ParseIP(ip)) {
			t.Errorf("%s would be contacted", ip)
		}
		if SafeDialControl()("tcp", net.JoinHostPort(ip, "80"), nil) == nil {
			t.Errorf("%s would be dialled", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "104.16.0.1", "2606:4700::1111", "2a00:1450:4001::1"} {
		if IsPrivateIP(net.ParseIP(ip)) {
			t.Errorf("%s is public", ip)
		}
	}
	if !IsPrivateIP(nil) || SafeDialControl()("tcp", "not-an-address:80", nil) == nil {
		t.Error("an address that cannot be read must be refused")
	}
}
