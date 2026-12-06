package ipreputation

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/httpclient"
)

func request(ctx context.Context, p Provider, cfg DriverConfig, ip string) (*httpclient.Response, error) {
	key, path := cfg.APIKey, url.PathEscape(ip)
	c := client(cfg)
	switch p {
	case VirusTotal:
		return c.Header("x-apikey", key).Get(ctx, "/ip_addresses/"+path)
	case AbuseIPDB:
		return c.Header("Key", key).QueryParam("ipAddress", ip).
			QueryParam("maxAgeInDays", strconv.Itoa(cfg.MaxAgeDays)).Get(ctx, "/check")
	case GreyNoise:
		return c.Header("key", key).Get(ctx, "/v3/ip/"+path)
	case OTX:
		kind := "IPv4"
		if strings.Contains(ip, ":") {
			kind = "IPv6"
		}
		return c.Header("X-OTX-API-KEY", key).Get(ctx, "/indicators/"+kind+"/"+path+"/general")
	case IPQualityScore:
		// ponytail: the key goes in the path (IPQS has no header auth); keep client logging off for this host.
		return c.QueryParam("strictness", strconv.Itoa(cfg.Strictness)).Get(ctx, "/"+url.PathEscape(key)+"/"+path)
	case CrowdSec:
		return c.Header("x-api-key", key).Get(ctx, "/smoke/"+path)
	default: // Shodan
		return c.Get(ctx, "/"+path)
	}
}

func bit(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func mapReputation(ctx context.Context, p Provider, cfg DriverConfig, quota *Quota, ip string, body any) (Reputation, error) {
	r := Reputation{IP: ip, Provider: p, CheckedAt: time.Now().UTC(), Tags: []string{}}
	switch p {
	case VirusTotal:
		a := at(body, "data", "attributes")
		stats := at(a, "last_analysis_stats")
		r.Malicious, r.Suspicious = intOr(at(stats, "malicious")), intOr(at(stats, "suspicious"))
		r.Harmless, r.Undetected = intOr(at(stats, "harmless")), intOr(at(stats, "undetected"))
		r.Score = intPtr(at(a, "reputation"))
		r.Country, r.ASN, r.ASOwner = str(a, "country"), intOr(at(a, "asn")), str(a, "as_owner")
		r.Network, r.AnalyzedAt, r.Tags = str(a, "network"), date(at(a, "last_analysis_date")), strs(at(a, "tags"))
	case AbuseIPDB:
		d := at(body, "data")
		score := intOr(at(d, "abuseConfidenceScore"))
		r.Malicious = bit(score >= cfg.Threshold)
		r.Suspicious = bit(score > 0 && score < cfg.Threshold)
		r.Harmless = bit(at(d, "isWhitelisted") == true)
		if _, ok := d.(map[string]any); ok {
			r.Score = &score
		}
		r.Country, r.ASOwner, r.AnalyzedAt = str(d, "countryCode"), str(d, "isp"), date(at(d, "lastReportedAt"))
		if usage := str(d, "usageType"); usage != "" {
			r.Tags = append(r.Tags, usage)
		}
		if at(d, "isTor") == true {
			r.Tags = append(r.Tags, "tor")
		}
		if n := intPtr(at(d, "totalReports")); n != nil {
			r.Tags = append(r.Tags, fmt.Sprintf("reports:%d", *n))
		}
	case GreyNoise:
		scanner, business := at(body, "internet_scanner_intelligence"), at(body, "business_service_intelligence")
		found, businessFound := at(scanner, "found") == true, at(business, "found") == true
		class := ""
		if found {
			class = str(scanner, "classification")
		}
		r.Malicious, r.Suspicious = bit(class == "malicious"), bit(class == "suspicious")
		r.Harmless = bit(class == "benign" || businessFound)
		meta := at(scanner, "metadata")
		r.Country, r.ASN = str(meta, "source_country_code"), asn(at(meta, "asn"))
		if r.ASOwner = str(meta, "organization"); r.ASOwner == "" {
			r.ASOwner = str(business, "name")
		}
		r.AnalyzedAt = date(at(scanner, "last_seen_timestamp"))
		for _, tag := range list(at(scanner, "tags")) {
			name := scalar(tag)
			if name == "" {
				name = str(tag, "name")
			}
			r.Tags = append(r.Tags, name)
		}
		if actor := str(scanner, "actor"); actor != "" && actor != "unknown" {
			r.Tags = append(r.Tags, "actor:"+actor)
		}
		for _, f := range []string{"tor", "vpn", "bot"} {
			if at(scanner, f) == true {
				r.Tags = append(r.Tags, f)
			}
		}
		if businessFound {
			name := str(business, "name")
			if name == "" {
				name = "unknown"
			}
			r.Tags = append(r.Tags, "business:"+name)
		}
		r.Tags = slices.DeleteFunc(r.Tags, func(tag string) bool { return tag == "" })
	case OTX:
		allowlisted := len(list(at(body, "validation"))) > 0
		if !allowlisted {
			r.Malicious = intOr(at(body, "pulse_info", "count"))
		}
		r.Harmless = bit(allowlisted)
		r.Score, r.Country = intPtr(at(body, "reputation")), str(body, "country_code")
		text := str(body, "asn")
		r.ASN = asn(text)
		// "AS15169 Google LLC" → "Google LLC"
		owner := text
		if len(text) > 2 && strings.EqualFold(text[:2], "AS") {
			if rest := strings.TrimLeft(text[2:], "0123456789"); len(rest) < len(text)-2 {
				owner = rest
			}
		}
		r.ASOwner = strings.TrimSpace(owner)
		if allowlisted {
			r.Tags = []string{"allowlisted"}
		}
	case Shodan:
		tags, vulns := strs(at(body, "tags")), strs(at(body, "vulns"))
		// ponytail: Shodan doesn't publish its tag list; these are the ones seen on hostile hosts. Configurable.
		r.Malicious = bit(slices.ContainsFunc(tags, func(tag string) bool { return slices.Contains(cfg.MaliciousTags, tag) }))
		r.Suspicious = int64(len(vulns))
		r.Tags = append(r.Tags, tags...)
		for _, port := range list(at(body, "ports")) {
			r.Tags = append(r.Tags, "port:"+scalar(port))
		}
		r.Tags = append(r.Tags, vulns...)
	case IPQualityScore:
		if at(body, "success") == false {
			message := str(body, "message")
			if message == "" {
				message = "IPQualityScore request failed."
			}
			if strings.Contains(strings.ToLower(message), "credits") {
				window := p.RateLimitWindow()
				if err := quota.Exhaust(ctx, window); err != nil {
					return Reputation{}, err
				}
				return Reputation{}, &QuotaExceededError{string(p), string(window), ResetsIn(window)}
			}
			return Reputation{}, &APIError{Provider: string(p), Status: 200, Message: message}
		}
		score := intPtr(at(body, "fraud_score"))
		if score != nil {
			r.Malicious = bit(*score >= cfg.Threshold)
			r.Suspicious = bit(*score >= cfg.SuspiciousThreshold && *score < cfg.Threshold)
		}
		r.Score, r.Country, r.ASN = score, str(body, "country_code"), intOr(at(body, "ASN"))
		if isp := str(body, "ISP"); isp != "N/A" {
			r.ASOwner = isp
		}
		for _, f := range [][2]string{{"proxy", "proxy"}, {"vpn", "vpn"}, {"tor", "tor"},
			{"active_vpn", "active_vpn"}, {"active_tor", "active_tor"}, {"recent_abuse", "recent_abuse"},
			{"frequent_abuser", "frequent_abuser"}, {"high_risk_attacks", "high_risk_attacks"},
			{"bot_status", "bot"}, {"is_crawler", "crawler"}, {"security_scanner", "scanner"}} {
			if at(body, f[0]) == true {
				r.Tags = append(r.Tags, f[1])
			}
		}
	case CrowdSec:
		rep := str(body, "reputation")
		r.Malicious, r.Suspicious = bit(rep == "malicious"), bit(rep == "suspicious")
		r.Harmless = bit(rep != "" && rep != "malicious" && rep != "suspicious" && rep != "unknown")
		r.Score = intPtr(at(body, "scores", "overall", "total"))
		r.Country, r.ASN, r.ASOwner = str(body, "location", "country"), intOr(at(body, "as_num")), str(body, "as_name")
		r.Network, r.AnalyzedAt = str(body, "ip_range"), date(at(body, "history", "last_seen"))
		for _, items := range []any{at(body, "behaviors"), at(body, "classifications", "classifications")} {
			for _, item := range list(items) {
				if name := str(item, "name"); name != "" {
					r.Tags = append(r.Tags, name)
				}
			}
		}
	}
	return r, nil
}

// at walks decoded JSON by object keys (string) and array indexes (int); nil when missing.
func at(v any, path ...any) any {
	for _, step := range path {
		switch s := step.(type) {
		case string:
			m, _ := v.(map[string]any)
			v = m[s]
		case int:
			a, _ := v.([]any)
			if s >= len(a) {
				return nil
			}
			v = a[s]
		}
	}
	return v
}

func list(v any) []any {
	a, _ := v.([]any)
	return a
}

// scalar is a non-empty string, number or bool as text; "" otherwise.
func scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

func str(v any, path ...any) string { return scalar(at(v, path...)) }

func strs(v any) []string {
	out := []string{}
	for _, item := range list(v) {
		if s := scalar(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func intPtr(v any) *int64 {
	var n int64
	switch x := v.(type) {
	case float64:
		n = int64(x)
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return nil
		}
		n = parsed
	default:
		return nil
	}
	return &n
}

func intOr(v any) int64 {
	if n := intPtr(v); n != nil {
		return *n
	}
	return 0
}

// asn reads "AS15169", "AS15169 Google LLC" or 15169 as 15169.
func asn(v any) int64 {
	text := strings.TrimLeft(scalar(v), "ASas ")
	end := strings.IndexFunc(text, func(c rune) bool { return c < '0' || c > '9' })
	if end >= 0 {
		text = text[:end]
	}
	n, _ := strconv.ParseInt(text, 10, 64)
	return n
}

// date reads a provider date: ISO 8601, "Y-m-d H:i:s" in UTC or a unix timestamp.
func date(v any) *time.Time {
	switch x := v.(type) {
	case float64:
		t := time.Unix(int64(x), 0).UTC()
		return &t
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, x); err == nil {
				t = t.UTC()
				return &t
			}
		}
	}
	return nil
}
