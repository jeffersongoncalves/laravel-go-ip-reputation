package ipreputation_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	ipr "github.com/jeffersongoncalves/laravel-go-ip-reputation"
)

type obj = map[string]any

func newApp(t *testing.T, env map[string]string) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{Packages: []laravel.Package{ipr.New()}}, laraveltest.Env(env))
}

func withKeys(configure ...func(cfg *ipr.Config)) *ipr.IPReputation {
	cfg := ipr.DefaultConfig()
	for p, d := range cfg.Drivers {
		d.APIKey = "key"
		cfg.Drivers[p] = d
	}
	for _, c := range configure {
		c(&cfg)
	}
	return ipr.WithConfig(cfg)
}

func setup(t *testing.T) (*httpclienttest.Fake, context.Context) {
	t.Helper()
	client := newApp(t, nil)
	return httpclienttest.New(client), client.Context()
}

func TestPublicIPsOnly(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !ipr.IsPublic(ip) {
			t.Error(ip)
		}
	}
	for _, ip := range []string{"10.0.0.1", "192.168.1.1", "172.16.0.1", "127.0.0.1", "169.254.1.1",
		"0.0.0.0", "240.0.0.1", "::1", "fd00::1", "fe80::1", "::ffff:8.8.8.8", "nope"} {
		if ipr.IsPublic(ip) {
			t.Error(ip)
		}
	}
}

func TestVirusTotalCheckMapsAndCaches(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*", httpclienttest.JSON(obj{"data": obj{"attributes": obj{
		"last_analysis_stats": obj{"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 20},
		"reputation":          -12, "country": "NL", "asn": 1234, "as_owner": "Bad Host",
		"network": "203.0.113.0/24", "last_analysis_date": 1_700_000_000, "tags": []any{"scanner"},
	}}}))
	ip := withKeys()
	first, err := ip.Check(ctx, "203.0.113.9", false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Provider != ipr.VirusTotal || first.Malicious != 3 || first.Suspicious != 1 || first.Harmless != 60 ||
		first.Undetected != 20 || *first.Score != -12 || first.ASN != 1234 || first.ASOwner != "Bad Host" ||
		first.AnalyzedAt.Unix() != 1_700_000_000 || !slices.Equal(first.Tags, []string{"scanner"}) || first.Verdict() != "malicious" {
		t.Errorf("first = %+v", first)
	}

	again, err := ip.Check(ctx, "203.0.113.9", false)
	if err != nil || !again.CheckedAt.Equal(first.CheckedAt) || again.Malicious != 3 {
		t.Errorf("again = %+v, %v", again, err)
	}
	fake.AssertSentCount(1)
	fake.AssertSent(func(req *httpclienttest.Request) bool {
		return req.URL == "https://www.virustotal.com/api/v3/ip_addresses/203.0.113.9" && req.HasHeader("x-apikey", "key")
	})
	if cached, ok := ip.Cached(ctx, "203.0.113.9"); !ok || cached.ASOwner != "Bad Host" {
		t.Error("not cached")
	}
	if _, err := ip.Check(ctx, "203.0.113.9", true); err != nil {
		t.Fatal(err)
	}
	fake.AssertSentCount(2)
}

func TestRefusesPrivateIPsAndMissingKeys(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*", httpclienttest.JSON(obj{}))
	ip := ipr.WithConfig(ipr.DefaultConfig())
	var notPublic *ipr.NotPublicError
	if _, err := ip.Check(ctx, "10.0.0.1", false); !errors.As(err, &notPublic) {
		t.Error(err)
	}
	var missing *ipr.MissingKeyError
	if _, err := ip.Check(ctx, "8.8.8.8", false); !errors.As(err, &missing) || missing.Provider != ipr.VirusTotal {
		t.Error(err)
	}
	fake.AssertNothingSent()
	// Shodan InternetDB needs no key.
	if _, err := ip.Check(ctx, "8.8.8.8", false, ipr.Shodan); err != nil {
		t.Fatal(err)
	}
	fake.AssertSentCount(1)
}

func TestQuotaStopsTheLookupPastTheLimit(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*", httpclienttest.JSON(obj{}))
	// ponytail: a daily window, so the test can't straddle a minute boundary.
	ip := withKeys(func(cfg *ipr.Config) {
		vt := cfg.Drivers[ipr.VirusTotal]
		vt.Limits.PerMinute, vt.Limits.PerDay = 0, 4
		cfg.Drivers[ipr.VirusTotal] = vt
	})
	for range 4 {
		if _, err := ip.Check(ctx, "8.8.8.8", true); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := ip.Available(ctx); ok {
		t.Error("still available")
	}
	var quota *ipr.QuotaExceededError
	_, err := ip.Check(ctx, "8.8.8.8", true)
	if !errors.As(err, &quota) || quota.Provider != "virustotal" || quota.Window != "per_day" ||
		quota.RetryAfter < time.Second || quota.RetryAfter > 24*time.Hour {
		t.Errorf("err = %v", err)
	}
	fake.AssertSentCount(4)
	left, err := ip.Quota().Remaining(ctx)
	if err != nil || len(left) != 2 || left[ipr.PerDay] != 0 || left[ipr.PerMonth] != 15_496 {
		t.Errorf("remaining = %v, %v", left, err)
	}
}

func TestA429ExhaustsTheWindowAndA404IsClean(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*virustotal*", httpclienttest.JSON(obj{}).WithStatus(429).WithHeader("Retry-After", "30")).
		Respond("*greynoise*", httpclienttest.JSON(obj{}).WithStatus(404)).
		Respond("*crowdsec*", httpclienttest.JSON(obj{"error": "bad key"}).WithStatus(401))
	ip := withKeys()

	var quota *ipr.QuotaExceededError
	if _, err := ip.Check(ctx, "8.8.8.8", true); !errors.As(err, &quota) || quota.RetryAfter != 30*time.Second {
		t.Errorf("err = %v", err)
	}
	if ok, _ := ip.Available(ctx); ok {
		t.Error("still available after a 429")
	}
	if clean, err := ip.Check(ctx, "1.1.1.1", true, ipr.GreyNoise); err != nil || clean.Verdict() != "clean" {
		t.Errorf("clean = %+v, %v", clean, err)
	}
	var api *ipr.APIError
	if _, err := ip.Check(ctx, "1.1.1.1", true, ipr.CrowdSec); !errors.As(err, &api) || api.Status != 401 || api.Message != "bad key" {
		t.Errorf("err = %v", err)
	}
}

func TestAbuseIPDBCheckAndReport(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*", httpclienttest.JSON(obj{"data": obj{
		"abuseConfidenceScore": 80, "countryCode": "CN", "isp": "Some ISP",
		"usageType": "Data Center/Web Hosting/Transit", "isTor": true, "totalReports": 12,
		"lastReportedAt": "2026-11-01T10:00:00+00:00", "isWhitelisted": false,
	}}))
	ip := withKeys()
	r, err := ip.Check(ctx, "8.8.4.4", false, ipr.AbuseIPDB)
	if err != nil {
		t.Fatal(err)
	}
	if r.Malicious != 1 || r.Suspicious != 0 || *r.Score != 80 || r.AnalyzedAt == nil ||
		!slices.Equal(r.Tags, []string{"Data Center/Web Hosting/Transit", "tor", "reports:12"}) {
		t.Errorf("r = %+v", r)
	}
	fake.AssertSent(func(req *httpclienttest.Request) bool {
		return strings.HasPrefix(req.URL, "https://api.abuseipdb.com/api/v2/check?") &&
			strings.Contains(req.URL, "maxAgeInDays=90") && req.HasHeader("Key", "key")
	})

	score, err := ip.Report(ctx, "8.8.4.4", []int{ipr.CategoryWebAppAttack, ipr.CategoryBadWebBot}, "probe /wp-login.php", time.Time{})
	if err != nil || score != 80 {
		t.Fatalf("score = %d, %v", score, err)
	}
	report := fake.Sent()[1]
	data := report.Data()
	if report.URL != "https://api.abuseipdb.com/api/v2/report" || data["categories"] != "21,19" ||
		data["comment"] != "probe /wp-login.php" || data["ip"] != "8.8.4.4" {
		t.Errorf("report = %s %v", report.URL, data)
	}
}

func TestOtherProvidersMap(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*greynoise*", httpclienttest.JSON(obj{
		"internet_scanner_intelligence": obj{
			"found": true, "classification": "malicious", "actor": "unknown",
			"tags": []any{obj{"name": "Mirai"}}, "tor": false, "vpn": true,
			"metadata":            obj{"source_country_code": "US", "asn": "AS15169", "organization": "Org"},
			"last_seen_timestamp": "2026-11-30 12:00:00",
		},
		"business_service_intelligence": obj{"found": false},
	})).
		Respond("*alienvault*", httpclienttest.JSON(obj{"validation": []any{}, "pulse_info": obj{"count": 5},
			"reputation": 0, "country_code": "RU", "asn": "AS15169 Google LLC"})).
		Respond("*shodan*", httpclienttest.JSON(obj{"tags": []any{"compromised"}, "vulns": []any{"CVE-1", "CVE-2"}, "ports": []any{22, 80}})).
		Respond("*ipqualityscore*", httpclienttest.JSON(obj{"success": true, "fraud_score": 80, "country_code": "BR",
			"ASN": 28573, "ISP": "N/A", "vpn": true, "bot_status": true})).
		Respond("*crowdsec*", httpclienttest.JSON(obj{"reputation": "suspicious", "scores": obj{"overall": obj{"total": 3}},
			"location": obj{"country": "DE"}, "as_num": 3320, "as_name": "DTAG", "ip_range": "8.8.8.0/24",
			"history": obj{"last_seen": "2026-12-01T00:00:00+00:00"}, "behaviors": []any{obj{"name": "http:scan"}},
			"classifications": obj{"classifications": []any{obj{"name": "proxy:tor"}}}}))
	ip := withKeys()

	g, err := ip.Lookup(ctx, "8.8.8.8", ipr.GreyNoise)
	if err != nil || g.Malicious != 1 || g.ASN != 15169 || !slices.Equal(g.Tags, []string{"Mirai", "vpn"}) || g.AnalyzedAt == nil {
		t.Errorf("greynoise = %+v, %v", g, err)
	}
	o, err := ip.Lookup(ctx, "2606:4700:4700::1111", ipr.OTX)
	if err != nil || o.Malicious != 5 || o.ASN != 15169 || o.ASOwner != "Google LLC" {
		t.Errorf("otx = %+v, %v", o, err)
	}
	fake.AssertSent(func(req *httpclienttest.Request) bool { return strings.Contains(req.URL, "/indicators/IPv6/") })
	s, err := ip.Lookup(ctx, "8.8.8.8", ipr.Shodan)
	if err != nil || s.Malicious != 1 || s.Suspicious != 2 || !slices.Equal(s.Tags, []string{"compromised", "port:22", "port:80", "CVE-1", "CVE-2"}) {
		t.Errorf("shodan = %+v, %v", s, err)
	}
	q, err := ip.Lookup(ctx, "8.8.8.8", ipr.IPQualityScore)
	if err != nil || q.Malicious != 0 || q.Suspicious != 1 || q.ASOwner != "" || !slices.Equal(q.Tags, []string{"vpn", "bot"}) {
		t.Errorf("ipqs = %+v, %v", q, err)
	}
	fake.AssertSent(func(req *httpclienttest.Request) bool {
		return strings.Contains(req.URL, "/api/json/ip/key/8.8.8.8?strictness=0")
	})
	c, err := ip.Lookup(ctx, "8.8.8.8", ipr.CrowdSec)
	if err != nil || c.Suspicious != 1 || *c.Score != 3 || c.ASN != 3320 || !slices.Equal(c.Tags, []string{"http:scan", "proxy:tor"}) || c.Verdict() != "suspicious" {
		t.Errorf("crowdsec = %+v, %v", c, err)
	}
}

func TestIPQualityScoreOutOfCreditsIsAQuotaError(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*", httpclienttest.JSON(obj{"success": false, "message": "You have insufficient credits."}))
	ip := withKeys()
	var quota *ipr.QuotaExceededError
	if _, err := ip.Lookup(ctx, "8.8.8.8", ipr.IPQualityScore); !errors.As(err, &quota) {
		t.Error(err)
	}
	if ok, _ := ip.Available(ctx, ipr.IPQualityScore); ok {
		t.Error("still available")
	}
}

func TestNetworkFromRIPEstat(t *testing.T) {
	fake, ctx := setup(t)
	fake.Respond("*prefix-overview*", httpclienttest.JSON(obj{"data": obj{"announced": true, "resource": "8.8.8.0/24",
		"asns": []any{obj{"asn": 15169, "holder": "GOOGLE"}}}})).
		Respond("*rir-geo*", httpclienttest.JSON(obj{"data": obj{"located_resources": []any{obj{"location": "US", "resource": "8.0.0.0/9"}}}}))
	ip := withKeys()
	n, err := ip.Network(ctx, "8.8.8.8", false)
	if err != nil || !n.Announced || n.Prefix != "8.8.8.0/24" || n.ASN != 15169 || n.ASName != "GOOGLE" ||
		n.RegistryCountry != "US" || n.RegistryBlock != "8.0.0.0/9" {
		t.Errorf("network = %+v, %v", n, err)
	}
	if _, err := ip.Network(ctx, "8.8.8.8", false); err != nil {
		t.Fatal(err)
	}
	fake.AssertSentCount(2)
}

func TestRegisterReadsEnv(t *testing.T) {
	client := newApp(t, map[string]string{
		"IP_REPUTATION_DRIVER":    "abuseipdb",
		"ABUSEIPDB_API_KEY":       "abuse-key",
		"IP_REPUTATION_CACHE_TTL": "60",
		"OTX_TIMEOUT":             "3",
	})
	cfg := ipr.From(client.Context()).Config()
	if cfg.Driver != ipr.AbuseIPDB || cfg.CacheTTL != time.Minute || cfg.DriverConfig(ipr.AbuseIPDB).APIKey != "abuse-key" ||
		cfg.DriverConfig(ipr.OTX).Timeout != 3*time.Second || cfg.DriverConfig(ipr.VirusTotal).Limits.PerMinute != 4 {
		t.Errorf("cfg = %+v", cfg)
	}
}
