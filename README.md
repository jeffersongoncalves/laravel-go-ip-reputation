![Laravel Go IP Reputation](banners/laravel-go-ip-reputation.png)

# Laravel Go IP Reputation

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-ip-reputation?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ip-reputation/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-ip-reputation/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-ip-reputation/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-ip-reputation?style=flat-square)](LICENSE.md)

IP reputation for [Laravel for Go](https://go.laravel.com). Ask a provider what it knows about a public IP, keep the verdict in the cache, and stay inside each provider's free tier:

- VirusTotal, AbuseIPDB, GreyNoise, AlienVault OTX, Shodan InternetDB (no key), IPQualityScore and CrowdSec CTI;
- one `Reputation` shape for all of them, with a `malicious` / `suspicious` / `clean` verdict;
- quota counters per minute, UTC day and UTC month, kept in the cache (a 429 stops the calls until its `Retry-After`);
- AbuseIPDB reports;
- BGP prefix, origin AS and registry country from RIPEstat (no key);
- the `ip-reputation:check` command.

Built on the framework's HTTP client and cache: `httpclienttest` fakes work in your tests.

Go port of [jeffersongoncalves/laravel-ip-reputation](https://github.com/jeffersongoncalves/laravel-ip-reputation).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-ip-reputation
```

```go
import ipr "github.com/jeffersongoncalves/laravel-go-ip-reputation"

laravel.Options{
	Packages: []laravel.Package{ipr.New()},
}
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `IP_REPUTATION_DRIVER` | `virustotal` | `virustotal`, `abuseipdb`, `greynoise`, `otx`, `shodan`, `ipqualityscore` or `crowdsec` |
| `IP_REPUTATION_CACHE_TTL` | `86400` | Seconds a verdict is reused |
| `IP_REPUTATION_CACHE_STORE` | default store | Store for verdicts and quota counters. Use a shared one (redis, database) when several servers share a key |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `OTX_API_KEY`, `IPQUALITYSCORE_API_KEY`, `CROWDSEC_CTI_API_KEY` | — | API keys |
| `<PROVIDER>_TIMEOUT` | `10` | Seconds, e.g. `ABUSEIPDB_TIMEOUT` |
| `VIRUSTOTAL_BASE_URL` | `https://www.virustotal.com/api/v3` | VirusTotal API |
| `IP_REPUTATION_RIPESTAT_URL` | `https://stat.ripe.net/data` | RIPEstat API |
| `IP_REPUTATION_RIPESTAT_SOURCEAPP` | — | Names your app to RIPE |
| `IP_REPUTATION_RIPESTAT_TIMEOUT` | `10` | Seconds |
| `IP_REPUTATION_NETWORK_CACHE_TTL` | `604800` | Seconds a network lookup is reused |

Default limits follow each free plan where the provider publishes it: VirusTotal 4/min, 500/day, 15.5K/month; AbuseIPDB 1000 checks and 1000 reports a day; IPQualityScore 1000/month. The others have none of ours (`0` = no limit). Thresholds and limits live in `DriverConfig`; change them in code, after the env is read:

```go
ipr.New(func(cfg *ipr.Config) {
	vt := cfg.Drivers[ipr.VirusTotal]
	vt.Limits.PerDay = 20_000 // paid key
	cfg.Drivers[ipr.VirusTotal] = vt
})
```

## Usage

```go
func example(r *web.Request) error {
	ip := ipr.From(r)
	reputation, err := ip.Check(r, "203.0.113.9", false) // cached for IP_REPUTATION_CACHE_TTL
	if err != nil {
		return err
	}
	if reputation.IsMalicious(1) {
		// reputation.Provider, Score, Country, ASN, ASOwner, Network, Tags...
	}

	ip.Check(r, "203.0.113.9", true, ipr.AbuseIPDB) // fresh, another provider
	ip.Cached(r, "203.0.113.9")                     // never calls the API
	ip.Available(r)                                 // quota left?

	ip.Report(r, "203.0.113.9", []int{ipr.CategoryWebAppAttack}, "GET /.env", time.Time{})
	network, err := ip.Network(r, "203.0.113.9", false) // prefix, AS, registry country
	// ...
}
```

```bash
laravel ip-reputation:check --driver=greynoise --fresh 203.0.113.9
```

What each provider's counts mean:

| Provider | Malicious | Suspicious | Harmless | Score |
|---|---|---|---|---|
| VirusTotal | engines | engines | engines | community reputation (negative = bad) |
| AbuseIPDB | 1 from `Threshold` (75) | 1 below it, above 0 | whitelisted | abuseConfidenceScore |
| GreyNoise | classification malicious | suspicious | benign or business service | — |
| OTX | pulses (0 when allowlisted) | — | allowlisted | OTX reputation |
| Shodan | a `MaliciousTags` tag | CVE count | — | — |
| IPQualityScore | 1 from `Threshold` (90) | 1 from `SuspiciousThreshold` (75) | — | fraud_score |
| CrowdSec | reputation malicious | suspicious | any other known reputation | overall total (0-5) |

A 404 from a provider means it knows nothing bad: a clean result, not an error.

Errors (the PHP package throws the same cases as exceptions), matched with `errors.As`:

- `*NotPublicError`: a private, loopback, link-local, reserved or IPv4-mapped address. Nothing is sent.
- `*MissingKeyError`: the provider needs a key. Nothing is sent.
- `*QuotaExceededError{Provider, Window, RetryAfter}`: our counters are full or the provider answered 429 (IPQualityScore: out of credits). AbuseIPDB refusing a report (same IP within 15 minutes) uses window `report`.
- `*APIError{Provider, Status, Message}`: the provider refused the call.
- Any other error comes from the HTTP client or the cache store.

Custom drivers (`IpReputation::extend` in PHP) aren't supported: the providers are a closed set.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
