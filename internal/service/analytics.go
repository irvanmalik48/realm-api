package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/irvanmalik48/realm-api/internal/model"
	"github.com/irvanmalik48/realm-api/internal/repository"
)

// AnalyticsService encapsulates business logic for analytics tracking and reporting.
type AnalyticsService struct {
	repo  *repository.AnalyticsRepository
	ipKey []byte
}

// NewAnalyticsService constructs an AnalyticsService.
// secret keys the address hashes, which could otherwise be reversed by trying every address.
func NewAnalyticsService(repo *repository.AnalyticsRepository, secret string) *AnalyticsService {
	key := sha256.Sum256([]byte("realm analytics address hash\x00" + secret))
	return &AnalyticsService{repo: repo, ipKey: key[:]}
}

func (s *AnalyticsService) hashIP(ip string) string {
	if ip == "" {
		return ""
	}
	mac := hmac.New(sha256.New, s.ipKey)
	mac.Write([]byte(ip))
	return hex.EncodeToString(mac.Sum(nil)[:16]) // 32 hex chars
}

// clip shortens a value sent by a browser to its column and drops bytes Postgres refuses.
func clip(value string, limit int) string {
	value = strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(value, ""), "\x00", ""))
	if runes := []rune(value); len(runes) > limit {
		return string(runes[:limit])
	}
	return value
}

// TrackEvent processes an incoming pageview event and persists it.
func (s *AnalyticsService) TrackEvent(ctx context.Context, req *model.TrackEventRequest, clientIP string) error {
	path := clip(req.Path, 512)
	if path == "" {
		path = "/"
	}

	// Auto-extract post slug if visiting a blog post
	postSlug := clip(req.PostSlug, 255)
	if postSlug == "" && strings.HasPrefix(path, "/blog/") {
		trimmed := strings.TrimPrefix(path, "/blog/")
		parts := strings.Split(trimmed, "?")
		slugPart := strings.Trim(parts[0], "/")
		if slugPart != "" && !strings.Contains(slugPart, "/") {
			postSlug = slugPart
		}
	}

	browser, os, deviceType := parseUserAgent(req.UserAgent)

	site := normalizeSite(req.Site)
	countryCode, countryName := resolveCountry(req.CountryCode, req.Country)

	pv := &model.PageView{
		Site:             clip(site, 100),
		CountryCode:      clip(countryCode, 10),
		Country:          clip(countryName, 100),
		Path:             path,
		Referrer:         clip(req.Referrer, 1024),
		UserAgent:        clip(req.UserAgent, 1024),
		Browser:          browser,
		OS:               os,
		DeviceType:       deviceType,
		SessionID:        clip(req.SessionID, 100),
		ScreenResolution: clip(req.ScreenResolution, 50),
		IPHash:           s.hashIP(clientIP),
	}

	if postSlug = clip(postSlug, 255); postSlug != "" {
		pv.PostSlug = &postSlug
	}

	return s.repo.RecordPageView(ctx, pv)
}

// GetStats returns aggregated analytics over the requested time period and site filter.
func (s *AnalyticsService) GetStats(ctx context.Context, period string, site string) (*model.AnalyticsStatsResponse, error) {
	return s.repo.GetAnalyticsStats(ctx, period, site)
}

// normalizeSite standardizes site hostnames without hardcoding any specific domain.
func normalizeSite(raw string) string {
	cleaned := strings.TrimSpace(strings.ToLower(raw))
	cleaned = strings.TrimPrefix(cleaned, "https://")
	cleaned = strings.TrimPrefix(cleaned, "http://")
	cleaned = strings.Split(cleaned, "/")[0]
	cleaned = strings.Split(cleaned, ":")[0]
	return cleaned
}

var countryNames = map[string]string{
	"US": "United States",
	"ID": "Indonesia",
	"SG": "Singapore",
	"JP": "Japan",
	"DE": "Germany",
	"GB": "United Kingdom",
	"CA": "Canada",
	"AU": "Australia",
	"FR": "France",
	"IN": "India",
	"NL": "Netherlands",
	"BR": "Brazil",
	"KR": "South Korea",
	"SE": "Sweden",
	"CH": "Switzerland",
	"IT": "Italy",
	"ES": "Spain",
	"RU": "Russia",
	"VN": "Vietnam",
	"MY": "Malaysia",
	"PH": "Philippines",
	"TH": "Thailand",
	"NZ": "New Zealand",
	"MX": "Mexico",
	"AR": "Argentina",
	"ZA": "South Africa",
	"PL": "Poland",
	"TR": "Turkey",
	"UA": "Ukraine",
	"NO": "Norway",
	"DK": "Denmark",
	"FI": "Finland",
	"IE": "Ireland",
	"AT": "Austria",
	"BE": "Belgium",
	"CZ": "Czech Republic",
	"PT": "Portugal",
	"RO": "Romania",
	"HU": "Hungary",
	"GR": "Greece",
	"IL": "Israel",
	"AE": "United Arab Emirates",
	"SA": "Saudi Arabia",
	"EG": "Egypt",
	"NG": "Nigeria",
	"KE": "Kenya",
	"CL": "Chile",
	"CO": "Colombia",
	"PE": "Peru",
	"PK": "Pakistan",
	"BD": "Bangladesh",
	"HK": "Hong Kong",
	"TW": "Taiwan",
}

// resolveCountry maps country code to standard country name.
func resolveCountry(code string, providedName string) (string, string) {
	cCode := strings.ToUpper(strings.TrimSpace(code))
	if cCode == "" || cCode == "XX" || cCode == "T1" {
		if strings.TrimSpace(providedName) != "" {
			return "", strings.TrimSpace(providedName)
		}
		return "", "Unknown"
	}
	if name, ok := countryNames[cCode]; ok {
		return cCode, name
	}
	if strings.TrimSpace(providedName) != "" {
		return cCode, strings.TrimSpace(providedName)
	}
	return cCode, cCode
}

// parseUserAgent extracts human-readable browser, OS, and device type.
func parseUserAgent(ua string) (browser, os, deviceType string) {
	if ua == "" {
		return "Unknown", "Unknown", "Desktop"
	}

	low := strings.ToLower(ua)

	// Device type
	switch {
	case strings.Contains(low, "ipad") || strings.Contains(low, "tablet"):
		deviceType = "Tablet"
	case strings.Contains(low, "mobi") || strings.Contains(low, "android") || strings.Contains(low, "iphone"):
		deviceType = "Mobile"
	default:
		deviceType = "Desktop"
	}

	// Operating System
	switch {
	case strings.Contains(low, "windows"):
		os = "Windows"
	case strings.Contains(low, "macintosh") || strings.Contains(low, "mac os"):
		os = "macOS"
	case strings.Contains(low, "android"):
		os = "Android"
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad"):
		os = "iOS"
	case strings.Contains(low, "linux"):
		os = "Linux"
	default:
		os = "Other"
	}

	// Browser
	switch {
	case strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "opr/") || strings.Contains(low, "opera"):
		browser = "Opera"
	case strings.Contains(low, "chrome") || strings.Contains(low, "crios"):
		browser = "Chrome"
	case strings.Contains(low, "firefox") || strings.Contains(low, "fxios"):
		browser = "Firefox"
	case strings.Contains(low, "safari") && !strings.Contains(low, "chrome"):
		browser = "Safari"
	default:
		browser = "Other"
	}

	return browser, os, deviceType
}
