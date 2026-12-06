package ipreputation

import (
	"context"
	"flag"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"
)

// CheckCommand is ip-reputation:check <ip> [--fresh] [--driver=].
type CheckCommand struct {
	fresh  bool
	driver string
}

func (*CheckCommand) Name() string        { return "ip-reputation:check" }
func (*CheckCommand) Description() string { return "Check the reputation of a public IP" }

func (c *CheckCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&c.fresh, "fresh", false, "Skip the cache (spends quota)")
	flags.StringVar(&c.driver, "driver", "", "Provider; the configured default when missing")
}

func (*CheckCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "IP", Description: "The IP address", Required: true}}
}

func (c *CheckCommand) Run(ctx context.Context, out *console.Console) error {
	var providers []Provider
	if c.driver != "" {
		p, err := ParseProvider(c.driver)
		if err != nil {
			return err
		}
		providers = append(providers, p)
	}
	r, err := From(ctx).Check(ctx, out.Args[0], c.fresh, providers...)
	if err != nil {
		return err
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	out.Linef("%s  %s", r.IP, strings.ToUpper(r.Verdict()))
	out.Linef("  provider: %s", r.Provider)
	out.Linef("  malicious: %d, suspicious: %d, harmless: %d, undetected: %d", r.Malicious, r.Suspicious, r.Harmless, r.Undetected)
	score := "-"
	if r.Score != nil {
		score = scalar(float64(*r.Score))
	}
	out.Linef("  score: %s", score)
	out.Linef("  country: %s", dash(r.Country))
	asnText := "-"
	if r.ASN != 0 {
		asnText = scalar(float64(r.ASN))
	}
	out.Linef("  asn: %s (%s)", asnText, dash(r.ASOwner))
	out.Linef("  network: %s", dash(r.Network))
	analyzed := "-"
	if r.AnalyzedAt != nil {
		analyzed = r.AnalyzedAt.Format(time.RFC3339)
	}
	out.Linef("  analyzed_at: %s", analyzed)
	out.Linef("  checked_at: %s", r.CheckedAt.Format(time.RFC3339))
	out.Linef("  tags: %s", dash(strings.Join(r.Tags, ", ")))
	return nil
}
