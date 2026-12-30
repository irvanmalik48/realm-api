package storage

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Image addresses can be signed, and the handler logs this error as it is.
func TestImageFetchErrorHidesTheAddress(t *testing.T) {
	previous := imageFetchClient
	t.Cleanup(func() { imageFetchClient = previous })
	imageFetchClient = &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		return nil, context.DeadlineExceeded
	})}

	_, err := FetchAndProcessImage(context.Background(), "https://8.8.8.8/a.png?signature=hidden-signature")
	if !errors.Is(err, ErrFetchImageFailed) || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), "hidden-") {
		t.Errorf("the address is in the error: %v", err)
	}
}
