package service

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestAddressHashIsKeyed(t *testing.T) {
	a, b := NewAnalyticsService(nil, "one"), NewAnalyticsService(nil, "two")
	if h := a.hashIP("203.0.113.1"); len(h) != 32 || h != a.hashIP("203.0.113.1") || h == b.hashIP("203.0.113.1") || h == a.hashIP("203.0.113.2") {
		t.Errorf("unexpected hash %q", h)
	}
	if a.hashIP("") != "" {
		t.Error("no address must give no hash")
	}
}

func TestClip(t *testing.T) {
	if got := clip(strings.Repeat("é", 20), 10); utf8.RuneCountInString(got) != 10 {
		t.Errorf("got %q", got)
	}
	if got := clip(" a\x00b\xff ", 10); got != "ab" {
		t.Errorf("got %q", got)
	}
}
