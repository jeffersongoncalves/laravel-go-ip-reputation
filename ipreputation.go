// Package ipreputation is IP reputation for Laravel for Go: ask VirusTotal, AbuseIPDB, GreyNoise,
// AlienVault OTX, Shodan InternetDB, IPQualityScore or CrowdSec CTI what they know about a public
// IP, keep the verdict in the cache, and never spend more than each provider's free tier allows.
package ipreputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclient"
)

// NotPublicError is anything but a public IPv4/IPv6 address; nothing was sent.
type NotPublicError struct{ IP string }

func (e *NotPublicError) Error() string { return fmt.Sprintf("[%s] is not a public IP address.", e.IP) }

// MissingKeyError means the provider needs an API key and none is set.
type MissingKeyError struct{ Provider Provider }

func (e *MissingKeyError) Error() string {
	return fmt.Sprintf("%s API key missing: set %s.", e.Provider, e.Provider.KeyEnv())
}

// QuotaExceededError means no requests are left in Window (ours or the provider's 429).
type QuotaExceededError struct {
	Provider, Window string
	RetryAfter       time.Duration
}

func (e *QuotaExceededError) Error() string {
	return fmt.Sprintf("%s %s quota exceeded, retry in %s.", e.Provider, e.Window, e.RetryAfter)
}

// APIError means the provider refused the call.
type APIError struct {
	Provider string
	Status   int
	Message  string
}

func (e *APIError) Error() string { return e.Provider + ": " + e.Message }

// Verdicts.
const (
	Malicious  = "malicious"
	Suspicious = "suspicious"
	Clean      = "clean"
)

// Reputation is what one provider knows about one IP. Counts are the provider's (antivirus
// engines, pulses, CVEs...) or 0/1 flags; empty fields mean the provider doesn't say.
type Reputation struct {
	IP         string     `json:"ip"`
	Provider   Provider   `json:"provider"`
	Malicious  int64      `json:"malicious"`
	Suspicious int64      `json:"suspicious"`
	Harmless   int64      `json:"harmless"`
	Undetected int64      `json:"undetected"`
	Score      *int64     `json:"score"`
	Country    string     `json:"country"`
	ASN        int64      `json:"asn"`
	ASOwner    string     `json:"as_owner"`
	Network    string     `json:"network"`
	AnalyzedAt *time.Time `json:"analyzed_at"`
	CheckedAt  time.Time  `json:"checked_at"`
	Tags       []string   `json:"tags"`
}

// IsMalicious reports at least threshold (min 1) malicious findings.
func (r Reputation) IsMalicious(threshold int64) bool { return r.Malicious >= max(threshold, 1) }

// IsSuspicious reports suspicious findings without malicious ones.
func (r Reputation) IsSuspicious() bool { return r.Malicious == 0 && r.Suspicious > 0 }

// Verdict is "malicious", "suspicious" or "clean".
func (r Reputation) Verdict() string {
	switch {
	case r.IsMalicious(1):
		return Malicious
	case r.IsSuspicious():
		return Suspicious
	default:
		return Clean
	}
}

// Network is the BGP prefix, origin AS and registry country of one IP (RIPEstat).
type Network struct {
	IP              string    `json:"ip"`
	Announced       bool      `json:"announced"`
	Prefix          string    `json:"prefix"`
	ASN             int64     `json:"asn"`
	ASName          string    `json:"as_name"`
	RegistryCountry string    `json:"registry_country"`
	RegistryBlock   string    `json:"registry_block"`
	CheckedAt       time.Time `json:"checked_at"`
}

// AbuseIPDB report categories (https://www.abuseipdb.com/categories) a scanner guard deals with.
const (
	CategoryPortScan     = 14
	CategoryHacking      = 15
	CategoryBruteForce   = 18
	CategoryBadWebBot    = 19
	CategoryWebAppAttack = 21
	CategorySSH          = 22
)

// IPReputation is the package and the service.
type IPReputation struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *IPReputation {
	return &IPReputation{configure: configure}
}

// WithConfig returns the service for cfg, without the package's env reading.
func WithConfig(cfg Config) *IPReputation {
	return &IPReputation{config: cfg}
}

// Register reads the env vars, installs the service and ip-reputation:check.
func (r *IPReputation) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	if name := env.String("IP_REPUTATION_DRIVER", ""); name != "" {
		p, err := ParseProvider(name)
		if err != nil {
			return err
		}
		cfg.Driver = p
	}
	seconds := func(name string, fallback time.Duration) time.Duration {
		return time.Duration(env.Int(name, int(fallback/time.Second))) * time.Second
	}
	cfg.CacheTTL = seconds("IP_REPUTATION_CACHE_TTL", cfg.CacheTTL)
	cfg.CacheStore = env.String("IP_REPUTATION_CACHE_STORE", "")
	cfg.Network.BaseURL = env.String("IP_REPUTATION_RIPESTAT_URL", cfg.Network.BaseURL)
	cfg.Network.SourceApp = env.String("IP_REPUTATION_RIPESTAT_SOURCEAPP", "")
	cfg.Network.Timeout = seconds("IP_REPUTATION_RIPESTAT_TIMEOUT", cfg.Network.Timeout)
	cfg.Network.CacheTTL = seconds("IP_REPUTATION_NETWORK_CACHE_TTL", cfg.Network.CacheTTL)
	for _, p := range Providers {
		d := cfg.Drivers[p]
		if p.KeyEnv() != "" {
			d.APIKey = env.String(p.KeyEnv(), "")
		}
		if p == VirusTotal {
			d.BaseURL = env.String("VIRUSTOTAL_BASE_URL", d.BaseURL)
		}
		d.Timeout = seconds(strings.ToUpper(string(p))+"_TIMEOUT", d.Timeout)
		cfg.Drivers[p] = d
	}
	for _, configure := range r.configure {
		configure(&cfg)
	}
	r.config = cfg
	app.Services(r)
	app.Commands(&CheckCommand{})
	return nil
}

// From returns the service installed on ctx's application.
func From(ctx context.Context) *IPReputation {
	return laravel.ServicesOf[*IPReputation](ctx)
}

// Config returns the settings in use.
func (r *IPReputation) Config() Config { return r.config }

// IsPublic reports a public IPv4/IPv6 address (no private, loopback, link-local, reserved or
// IPv4-mapped range).
func IsPublic(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4In6() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() {
		return false
	}
	if addr.Is4() {
		first := addr.As4()[0]
		return first != 0 && first < 240
	}
	return true
}

func (r *IPReputation) provider(p []Provider) Provider {
	if len(p) > 0 && p[0] != "" {
		return p[0]
	}
	return r.config.Driver
}

// Quota returns the lookup counters of provider (the default driver when omitted).
func (r *IPReputation) Quota(provider ...Provider) *Quota {
	p := r.provider(provider)
	return NewQuota(r.config.CacheStore, string(p), r.config.DriverConfig(p).Limits)
}

// Available reports whether provider can take one more lookup right now.
func (r *IPReputation) Available(ctx context.Context, provider ...Provider) (bool, error) {
	return r.Quota(provider...).Available(ctx)
}

func resultKey(ip string, p Provider) string {
	return fmt.Sprintf("ip-reputation:result:%s:%s", p, ip)
}

// Check returns the reputation of one public IP, from the cache when it was checked within
// CacheTTL. fresh skips the cache (and spends quota).
func (r *IPReputation) Check(ctx context.Context, ip string, fresh bool, provider ...Provider) (Reputation, error) {
	if !IsPublic(ip) {
		return Reputation{}, &NotPublicError{ip}
	}
	p := r.provider(provider)
	if !fresh {
		if cached, ok := r.Cached(ctx, ip, p); ok {
			return cached, nil
		}
	}
	reputation, err := r.Lookup(ctx, ip, p)
	if err != nil {
		return Reputation{}, err
	}
	return reputation, store(ctx, r.config.CacheStore).Put(ctx, resultKey(ip, p), reputation, r.config.CacheTTL)
}

// Cached returns the cached result, without ever calling the API.
func (r *IPReputation) Cached(ctx context.Context, ip string, provider ...Provider) (Reputation, bool) {
	// A value that no longer reads as a Reputation (older shape) counts as a miss.
	cached, ok, err := store(ctx, r.config.CacheStore).Get[Reputation](ctx, resultKey(ip, r.provider(provider)))
	return cached, ok && err == nil
}

func client(cfg DriverConfig) *httpclient.Client {
	return httpclient.BaseURL(strings.TrimRight(cfg.BaseURL, "/")).AcceptJSON().Timeout(cfg.Timeout)
}

// Lookup is the uncached call: one quota slot, a 429 as a [*QuotaExceededError], a 404 as a clean
// result ("the provider knows nothing bad about this IP").
func (r *IPReputation) Lookup(ctx context.Context, ip string, provider ...Provider) (Reputation, error) {
	p := r.provider(provider)
	cfg := r.config.DriverConfig(p)
	if p.KeyEnv() != "" && strings.TrimSpace(cfg.APIKey) == "" {
		return Reputation{}, &MissingKeyError{p}
	}
	quota := r.Quota(p)
	if err := quota.Consume(ctx); err != nil {
		return Reputation{}, err
	}

	res, err := request(ctx, p, cfg, ip)
	if err != nil {
		return Reputation{}, err
	}
	switch {
	case res.Status == 429:
		window := p.RateLimitWindow()
		if err := quota.Exhaust(ctx, window); err != nil {
			return Reputation{}, err
		}
		return Reputation{}, &QuotaExceededError{string(p), string(window), retryAfter(res, window)}
	case res.Status == 404:
		return mapReputation(ctx, p, cfg, quota, ip, map[string]any{})
	case res.Failed():
		return Reputation{}, apiError(string(p), res)
	}
	return mapReputation(ctx, p, cfg, quota, ip, decode(res.Body))
}

// Network returns the BGP prefix, origin AS and registry country of one public IP, from RIPEstat
// (no key). Cached for Network.CacheTTL; fresh skips the cache.
func (r *IPReputation) Network(ctx context.Context, ip string, fresh bool) (Network, error) {
	if !IsPublic(ip) {
		return Network{}, &NotPublicError{ip}
	}
	key := "ip-reputation:network:" + ip
	c := store(ctx, r.config.CacheStore)
	if !fresh {
		if cached, ok, err := c.Get[Network](ctx, key); ok && err == nil {
			return cached, nil
		}
	}
	cfg := r.config.Network
	query := url.Values{"resource": {ip}}
	if cfg.SourceApp != "" {
		query.Set("sourceapp", cfg.SourceApp)
	}
	fetch := func(path string) (any, error) {
		res, err := httpclient.BaseURL(strings.TrimRight(cfg.BaseURL, "/")).AcceptJSON().
			Timeout(cfg.Timeout).Query(query).Get(ctx, path)
		if err != nil {
			return nil, err
		}
		if res.Failed() {
			return nil, apiError("ripestat", res)
		}
		return at(decode(res.Body), "data"), nil
	}
	prefix, err := fetch("/prefix-overview/data.json")
	if err != nil {
		return Network{}, err
	}
	geo, err := fetch("/rir-geo/data.json")
	if err != nil {
		return Network{}, err
	}
	geo = at(geo, "located_resources", 0)
	network := Network{
		IP:              ip,
		Announced:       at(prefix, "announced") == true,
		ASN:             intOr(at(prefix, "asns", 0, "asn")),
		ASName:          str(prefix, "asns", 0, "holder"),
		RegistryCountry: str(geo, "location"),
		RegistryBlock:   str(geo, "resource"),
		CheckedAt:       time.Now().UTC(),
	}
	if network.Announced {
		network.Prefix = str(prefix, "resource")
	}
	return network, c.Put(ctx, key, network, cfg.CacheTTL)
}

// ReportQuota returns the counters of AbuseIPDB reports.
func (r *IPReputation) ReportQuota() *Quota {
	return NewQuota(r.config.CacheStore, "abuseipdb-report", r.config.DriverConfig(AbuseIPDB).ReportLimits)
}

// Report reports an abusive IP to AbuseIPDB (POST /report) and spends the ReportLimits quota.
// AbuseIPDB takes the same IP once per 15 minutes: a refusal (429) is a [*QuotaExceededError] in
// window "report". comment is shown publicly: never put personal data in it. reportedAt may be zero.
// Returns the IP's abuse confidence score after the report.
func (r *IPReputation) Report(ctx context.Context, ip string, categories []int, comment string, reportedAt time.Time) (int64, error) {
	cfg := r.config.DriverConfig(AbuseIPDB)
	if strings.TrimSpace(cfg.APIKey) == "" {
		return 0, &MissingKeyError{AbuseIPDB}
	}
	if err := r.ReportQuota().Consume(ctx); err != nil {
		return 0, err
	}
	ids := make([]string, len(categories))
	for i, c := range categories {
		ids[i] = strconv.Itoa(c)
	}
	form := url.Values{"ip": {ip}, "categories": {strings.Join(ids, ",")}}
	if comment != "" {
		form.Set("comment", comment)
	}
	if !reportedAt.IsZero() {
		form.Set("timestamp", reportedAt.UTC().Format(time.RFC3339))
	}
	res, err := client(cfg).Header("Key", cfg.APIKey).Form(form).Post(ctx, "/report")
	if err != nil {
		return 0, err
	}
	if res.Status == 429 {
		return 0, &QuotaExceededError{"abuseipdb", "report", retryAfter(res, PerMinute)}
	}
	if res.Failed() {
		return 0, apiError("abuseipdb", res)
	}
	return intOr(at(decode(res.Body), "data", "abuseConfidenceScore")), nil
}

func retryAfter(res *httpclient.Response, window Window) time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(res.Header.Get("Retry-After"))); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	return ResetsIn(window)
}

func apiError(provider string, res *httpclient.Response) error {
	body := decode(res.Body)
	message := ""
	for _, key := range []string{"message", "error", "detail"} {
		if message = str(body, key); message != "" {
			break
		}
	}
	if message == "" {
		message = str(body, "errors", 0, "detail")
	}
	if text := strings.TrimSpace(res.Text()); message == "" && text != "" && len(text) <= 300 {
		message = text
	}
	if message == "" {
		message = fmt.Sprintf("HTTP %d", res.Status)
	}
	return &APIError{Provider: provider, Status: res.Status, Message: message}
}

func decode(body []byte) any {
	var v any
	_ = json.Unmarshal(body, &v)
	return v
}
