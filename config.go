package ipreputation

import (
	"fmt"
	"strings"
	"time"
)

// Provider is a bundled reputation provider.
type Provider string

const (
	VirusTotal     Provider = "virustotal"
	AbuseIPDB      Provider = "abuseipdb"
	GreyNoise      Provider = "greynoise"
	OTX            Provider = "otx"
	Shodan         Provider = "shodan"
	IPQualityScore Provider = "ipqualityscore"
	CrowdSec       Provider = "crowdsec"
)

// Providers lists every bundled provider.
var Providers = []Provider{VirusTotal, AbuseIPDB, GreyNoise, OTX, Shodan, IPQualityScore, CrowdSec}

// ParseProvider reads a config name, case-insensitively.
func ParseProvider(name string) (Provider, error) {
	for _, p := range Providers {
		if string(p) == strings.ToLower(name) {
			return p, nil
		}
	}
	return "", fmt.Errorf("unknown IP reputation driver [%s]", name)
}

// KeyEnv is the env var holding the API key; "" for Shodan InternetDB, which needs none.
func (p Provider) KeyEnv() string {
	switch p {
	case Shodan:
		return ""
	case CrowdSec:
		return "CROWDSEC_CTI_API_KEY"
	default:
		return strings.ToUpper(string(p)) + "_API_KEY"
	}
}

// RateLimitWindow is the window a 429 most likely means for this provider.
func (p Provider) RateLimitWindow() Window {
	switch p {
	case AbuseIPDB:
		return PerDay
	case IPQualityScore:
		return PerMonth
	default:
		return PerMinute
	}
}

func (p Provider) defaultBaseURL() string {
	return map[Provider]string{
		VirusTotal:     "https://www.virustotal.com/api/v3",
		AbuseIPDB:      "https://api.abuseipdb.com/api/v2",
		GreyNoise:      "https://api.greynoise.io",
		OTX:            "https://otx.alienvault.com/api/v1",
		Shodan:         "https://internetdb.shodan.io",
		IPQualityScore: "https://ipqualityscore.com/api/json/ip",
		CrowdSec:       "https://cti.api.crowdsec.net/v2",
	}[p]
}

// Window is a calendar quota window, in UTC.
type Window string

const (
	PerMinute Window = "per_minute"
	PerDay    Window = "per_day"
	PerMonth  Window = "per_month"
)

// Windows lists the windows, shortest first.
var Windows = []Window{PerMinute, PerDay, PerMonth}

// Limits are the requests allowed per window; 0 = no limit of ours (a 429 still stops the calls
// until its Retry-After).
type Limits struct {
	PerMinute, PerDay, PerMonth int64
}

// Get returns the limit of window.
func (l Limits) Get(window Window) int64 {
	switch window {
	case PerMinute:
		return l.PerMinute
	case PerDay:
		return l.PerDay
	default:
		return l.PerMonth
	}
}

// DriverConfig is one provider's settings. Fields a provider doesn't use are ignored.
type DriverConfig struct {
	APIKey  string        // <PROVIDER>_API_KEY (CROWDSEC_CTI_API_KEY for CrowdSec)
	BaseURL string        // VIRUSTOTAL_BASE_URL for VirusTotal; the provider's API otherwise
	Timeout time.Duration // <PROVIDER>_TIMEOUT, seconds, default 10
	// Lookups allowed. Defaults = the free plan where the provider publishes it.
	Limits Limits
	// AbuseIPDB: reports allowed (Report), 1000/day.
	ReportLimits Limits
	// AbuseIPDB: reports considered, 1-365 days (90).
	MaxAgeDays int
	// AbuseIPDB abuseConfidenceScore (75) / IPQualityScore fraud_score (90) from which the IP is
	// malicious.
	Threshold int64
	// IPQualityScore fraud_score from which the IP is suspicious (75).
	SuspiciousThreshold int64
	// IPQualityScore strictness 0-3 (0).
	Strictness int
	// Shodan tags that make an IP malicious.
	MaliciousTags []string
}

// DefaultDriverConfig is provider's defaults (no API key).
func DefaultDriverConfig(p Provider) DriverConfig {
	var limits Limits
	switch p {
	case VirusTotal:
		limits = Limits{PerMinute: 4, PerDay: 500, PerMonth: 15_500}
	case AbuseIPDB:
		limits = Limits{PerDay: 1000}
	case IPQualityScore:
		limits = Limits{PerMonth: 1000}
	}
	threshold := int64(75)
	if p == IPQualityScore {
		threshold = 90
	}
	return DriverConfig{
		BaseURL:             p.defaultBaseURL(),
		Timeout:             10 * time.Second,
		Limits:              limits,
		ReportLimits:        Limits{PerDay: 1000},
		MaxAgeDays:          90,
		Threshold:           threshold,
		SuspiciousThreshold: 75,
		MaliciousTags:       []string{"compromised", "malware", "c2"},
	}
}

// NetworkConfig holds the RIPEstat settings of [IPReputation.Network].
type NetworkConfig struct {
	BaseURL   string        // IP_REPUTATION_RIPESTAT_URL, default https://stat.ripe.net/data
	SourceApp string        // IP_REPUTATION_RIPESTAT_SOURCEAPP: names your app to RIPE
	Timeout   time.Duration // IP_REPUTATION_RIPESTAT_TIMEOUT, seconds (10)
	CacheTTL  time.Duration // IP_REPUTATION_NETWORK_CACHE_TTL, seconds (one week)
}

// Config holds the package settings, read from env vars by Register.
type Config struct {
	Driver   Provider      // IP_REPUTATION_DRIVER, default virustotal
	CacheTTL time.Duration // IP_REPUTATION_CACHE_TTL: seconds a verdict is reused (one day)
	// IP_REPUTATION_CACHE_STORE: cache store for verdicts and quota counters; "" = the default
	// store. Use a shared store (redis, database) when several servers share one key.
	CacheStore string
	Network    NetworkConfig
	Drivers    map[Provider]DriverConfig
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	drivers := map[Provider]DriverConfig{}
	for _, p := range Providers {
		drivers[p] = DefaultDriverConfig(p)
	}
	return Config{
		Driver:   VirusTotal,
		CacheTTL: 24 * time.Hour,
		Network: NetworkConfig{
			BaseURL:  "https://stat.ripe.net/data",
			Timeout:  10 * time.Second,
			CacheTTL: 7 * 24 * time.Hour,
		},
		Drivers: drivers,
	}
}

// DriverConfig returns provider's settings (its defaults when missing).
func (c Config) DriverConfig(p Provider) DriverConfig {
	if d, ok := c.Drivers[p]; ok {
		return d
	}
	return DefaultDriverConfig(p)
}
