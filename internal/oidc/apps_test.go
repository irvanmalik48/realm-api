package oidc

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRefusalsAreLoggedOncePerMinute(t *testing.T) {
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	a, start := NewApps(nil), time.Now()
	for _, seconds := range []int{0, 1, 59, 60, 61, 119, 120} {
		a.refused("realm-hq", "wrong secret", start.Add(time.Duration(seconds)*time.Second))
	}
	if n := strings.Count(out.String(), "refused app credentials"); n != 3 {
		t.Errorf("expected 3 warnings in two minutes, got %d:\n%s", n, out.String())
	}
}
