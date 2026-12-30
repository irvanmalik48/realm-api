package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/security"
	"github.com/sony/gobreaker"
)

var (
	ErrMissingAPIKey = errors.New("missing LASTFM_API_KEY")
	ErrNotFound      = errors.New("resource not found")
	ErrUpstreamError = errors.New("failed to fetch LastFM data")

	ErrInvalidLastFMUser = errors.New("invalid LastFM username")
)

// lastFMUsername allows a little more than Last.fm does today (2 to 15 characters).
var lastFMUsername = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type UpstreamError struct {
	Message    string
	StatusCode int
}

func (e *UpstreamError) Error() string {
	return fmt.Sprintf("lastfm upstream error (%d): %s", e.StatusCode, e.Message)
}

type LastFMService interface {
	GetRecentTracks(ctx context.Context, username string, limit int) (*model.LastFMTrackResponseBody, error)
	GetUserInfo(ctx context.Context, username string) (*model.LastFMUserResponseBody, error)
}

const (
	// lastFMMaxCacheEntries caps memory used by caller-supplied usernames.
	lastFMMaxCacheEntries = 1024
	// lastFMStaleRetention is how long an expired entry is kept as a fallback
	// for upstream outages before it is evicted.
	lastFMStaleRetention = 1 * time.Hour
	// lastFMMaxErrorBody bounds how much of an upstream error body is read.
	lastFMMaxErrorBody = 4 * 1024
	lastFMMaxBody      = 4 << 20
)

type lastFMCacheItem struct {
	data      interface{}
	expiresAt time.Time
}

// storeCache inserts an entry, evicting long-stale entries and enforcing the size cap.
func (s *lastFMService) storeCache(key string, data interface{}, ttl time.Duration) {
	now := time.Now()

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	if _, exists := s.cache[key]; !exists && len(s.cache) >= lastFMMaxCacheEntries {
		cutoff := now.Add(-lastFMStaleRetention)
		for k, v := range s.cache {
			if v.expiresAt.Before(cutoff) {
				delete(s.cache, k)
			}
		}
		// Still full: drop the entry closest to (or furthest past) expiry.
		if len(s.cache) >= lastFMMaxCacheEntries {
			var oldestKey string
			var oldest time.Time
			for k, v := range s.cache {
				if oldestKey == "" || v.expiresAt.Before(oldest) {
					oldestKey, oldest = k, v.expiresAt
				}
			}
			delete(s.cache, oldestKey)
		}
	}

	s.cache[key] = lastFMCacheItem{data: data, expiresAt: now.Add(ttl)}
}

type lastFMService struct {
	httpClient *http.Client
	cb         *gobreaker.CircuitBreaker
	cache      map[string]lastFMCacheItem
	apiKey     string
	apiSecret  string
	baseURL    string
	cacheMu    sync.RWMutex
}

func NewLastFMService(apiKey, apiSecret string) LastFMService {
	cb := gobreaker.NewCircuitBreaker(gobreaker.Settings{
		Name:        "LastFM",
		MaxRequests: 3,
		Interval:    10 * time.Second,
		Timeout:     30 * time.Second,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 5
		},
	})

	return &lastFMService{
		apiKey:    apiKey,
		apiSecret: apiSecret,
		baseURL:   "https://ws.audioscrobbler.com/2.0/",
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		cb:    cb,
		cache: make(map[string]lastFMCacheItem),
	}
}

// withoutKey removes the request address, which holds the API key, from an HTTP client
// error. A redirect can repeat the address in the cause, so that is checked too.
func (s *lastFMService) withoutKey(err error) error {
	err = security.WithoutURL(err)
	if msg := err.Error(); strings.Contains(msg, s.apiKey) {
		return errors.New(strings.ReplaceAll(msg, s.apiKey, "[key]"))
	}
	return err
}

func (s *lastFMService) GetRecentTracks(ctx context.Context, username string, limit int) (*model.LastFMTrackResponseBody, error) {
	if s.apiKey == "" {
		return nil, ErrMissingAPIKey
	}
	if !lastFMUsername.MatchString(username) {
		return nil, ErrInvalidLastFMUser
	}

	cacheKey := fmt.Sprintf("tracks:%s:%d", username, limit)
	s.cacheMu.RLock()
	item, ok := s.cache[cacheKey]
	if ok && time.Now().Before(item.expiresAt) {
		res := item.data.(*model.LastFMTrackResponseBody)
		s.cacheMu.RUnlock()
		return res, nil
	}
	s.cacheMu.RUnlock()

	body, err := s.cb.Execute(func() (interface{}, error) {
		endpoint, err := url.Parse(s.baseURL)
		if err != nil {
			return nil, err
		}

		q := endpoint.Query()
		q.Set("method", "user.getrecenttracks")
		q.Set("user", username)
		q.Set("api_key", s.apiKey)
		q.Set("format", "json")
		q.Set("limit", strconv.Itoa(limit))
		endpoint.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return nil, s.withoutKey(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, lastFMMaxErrorBody))
			return nil, &UpstreamError{
				StatusCode: resp.StatusCode,
				Message:    strings.ReplaceAll(string(bodyBytes), s.apiKey, "[key]"),
			}
		}

		var result model.LastFMTrackResponseBody
		if err := json.NewDecoder(io.LimitReader(resp.Body, lastFMMaxBody)).Decode(&result); err != nil {
			return nil, err
		}
		return &result, nil
	})

	if err != nil {
		// Fallback: Return stale cache if available when circuit breaker trips or upstream fails
		s.cacheMu.RLock()
		if item, ok := s.cache[cacheKey]; ok && item.data != nil {
			res := item.data.(*model.LastFMTrackResponseBody)
			s.cacheMu.RUnlock()
			return res, nil
		}
		s.cacheMu.RUnlock()
		return nil, err
	}

	result := body.(*model.LastFMTrackResponseBody)
	s.storeCache(cacheKey, result, 30*time.Second)

	return result, nil
}

func (s *lastFMService) GetUserInfo(ctx context.Context, username string) (*model.LastFMUserResponseBody, error) {
	if s.apiKey == "" {
		return nil, ErrMissingAPIKey
	}
	if !lastFMUsername.MatchString(username) {
		return nil, ErrInvalidLastFMUser
	}

	cacheKey := "user:" + username
	s.cacheMu.RLock()
	item, ok := s.cache[cacheKey]
	if ok && time.Now().Before(item.expiresAt) {
		res := item.data.(*model.LastFMUserResponseBody)
		s.cacheMu.RUnlock()
		return res, nil
	}
	s.cacheMu.RUnlock()

	body, err := s.cb.Execute(func() (interface{}, error) {
		endpoint, err := url.Parse(s.baseURL)
		if err != nil {
			return nil, err
		}

		q := endpoint.Query()
		q.Set("method", "user.getinfo")
		q.Set("user", username)
		q.Set("api_key", s.apiKey)
		q.Set("format", "json")
		endpoint.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, err
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			return nil, s.withoutKey(err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, lastFMMaxErrorBody))
			return nil, &UpstreamError{
				StatusCode: resp.StatusCode,
				Message:    strings.ReplaceAll(string(bodyBytes), s.apiKey, "[key]"),
			}
		}

		var result model.LastFMUserResponseBody
		if err := json.NewDecoder(io.LimitReader(resp.Body, lastFMMaxBody)).Decode(&result); err != nil {
			return nil, err
		}
		return &result, nil
	})

	if err != nil {
		s.cacheMu.RLock()
		if item, ok := s.cache[cacheKey]; ok && item.data != nil {
			res := item.data.(*model.LastFMUserResponseBody)
			s.cacheMu.RUnlock()
			return res, nil
		}
		s.cacheMu.RUnlock()
		return nil, err
	}

	result := body.(*model.LastFMUserResponseBody)
	s.storeCache(cacheKey, result, 10*time.Minute)

	return result, nil
}
