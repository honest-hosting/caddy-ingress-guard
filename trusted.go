package ingressguard

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"google.golang.org/protobuf/proto"

	"github.com/honest-hosting/caddy-ingress-guard/bundle"
	"github.com/honest-hosting/caddy-ingress-guard/bundle/bundlepb"
)

func init() {
	caddy.RegisterModule(TrustedProxies{})
}

// TrustedProxies is an http.ip_sources module for a server's trusted_proxies (DR-15). The ranges
// come from the active layer:dc bundle's trusted_proxies section (the DC's ingress addresses,
// from Consul hh-ingress), else from the static fallback ranges given in config:
//
//	servers {
//		trusted_proxies ingress_guard {$CADDY_TRUSTED_PROXIES}
//		client_ip_headers X-Real-IP
//		trusted_proxies_strict
//	}
//
// The bundle's list replaces the fallback; it is never merged with it. When the ingress_guard
// app isn't configured (the module is present but off), only the fallback applies, so the same
// Caddyfile works with the module on or off. An empty fallback trusts nothing.
type TrustedProxies struct {
	// Fallback ranges (CIDRs or single IPs), used until a layer:dc bundle with a non-empty
	// trusted_proxies section is active.
	Fallback []string `json:"fallback,omitempty"`

	fallback []netip.Prefix
	app      *App // nil when ingress_guard isn't configured
}

// CaddyModule returns the Caddy module information.
func (TrustedProxies) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.ip_sources.ingress_guard",
		New: func() caddy.Module { return new(TrustedProxies) },
	}
}

// Provision parses the fallback and attaches to the ingress_guard app, if it is configured.
func (t *TrustedProxies) Provision(ctx caddy.Context) error {
	for _, s := range t.Fallback {
		p, err := caddyhttp.CIDRExpressionToPrefix(s)
		if err != nil {
			return fmt.Errorf("ingress_guard trusted_proxies: %w", err)
		}
		t.fallback = append(t.fallback, p)
	}
	appIface, err := ctx.AppIfConfigured("ingress_guard")
	switch {
	case errors.Is(err, caddy.ErrNotConfigured):
		return nil
	case err != nil:
		return fmt.Errorf("ingress_guard trusted_proxies: loading app: %w", err)
	}
	t.app = appIface.(*App)
	return nil
}

// GetIPRanges returns the active layer:dc ranges, else the fallback. Caddy calls it for every
// request, so it only reads a precomputed slice.
func (t *TrustedProxies) GetIPRanges(_ *http.Request) []netip.Prefix {
	if t.app != nil && t.app.rt != nil {
		if s := t.app.rt.snapshot(); s != nil && len(s.trusted) > 0 {
			return s.trusted
		}
	}
	return t.fallback
}

// UnmarshalCaddyfile parses `trusted_proxies ingress_guard [<ranges...>]`.
func (t *TrustedProxies) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if !d.Next() {
		return nil
	}
	t.Fallback = append(t.Fallback, d.RemainingArgs()...)
	return nil
}

// checkTrustedProxies validates a payload's trusted_proxies section at accept time: only layer:dc
// bundles may carry it, and every entry must parse and be narrower than /0.
func checkTrustedProxies(target string, pl *bundlepb.Payload) error {
	b := bundle.Section(pl, bundle.SectionTrustedProxies)
	if b == nil {
		return nil
	}
	if !strings.HasPrefix(target, bundle.TargetDCPrefix) {
		return &bundle.Error{Reason: bundle.ReasonUnsupportedSection,
			Detail: "trusted_proxies is a layer:dc section, not allowed in " + target}
	}
	_, err := parseTrustedProxies(b)
	return err
}

// parseTrustedProxies decodes a trusted_proxies section body.
func parseTrustedProxies(b []byte) ([]netip.Prefix, error) {
	tp := &bundlepb.TrustedProxiesSection{}
	if err := proto.Unmarshal(b, tp); err != nil {
		return nil, &bundle.Error{Reason: bundle.ReasonBadPayload, Detail: "trusted_proxies: " + err.Error()}
	}
	out := make([]netip.Prefix, 0, len(tp.GetCidrs()))
	for _, s := range tp.GetCidrs() {
		p, err := caddyhttp.CIDRExpressionToPrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, &bundle.Error{Reason: bundle.ReasonBadPayload, Detail: "trusted_proxies: " + err.Error()}
		}
		if p.Bits() == 0 {
			return nil, &bundle.Error{Reason: bundle.ReasonBadPayload, Detail: "trusted_proxies: " + s + " trusts every address"}
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// trustedFrom returns the active layer:dc bundle's trusted proxies, or nil. Sections were
// validated when accepted, so a decode error here only drops the list (the fallback applies).
func trustedFrom(layers map[string]*layer) []netip.Prefix {
	for target, l := range layers {
		if !strings.HasPrefix(target, bundle.TargetDCPrefix) {
			continue
		}
		if b := bundle.Section(l.payload, bundle.SectionTrustedProxies); b != nil {
			if ps, err := parseTrustedProxies(b); err == nil && len(ps) > 0 {
				return ps
			}
		}
	}
	return nil
}

// Interface guards.
var (
	_ caddy.Provisioner       = (*TrustedProxies)(nil)
	_ caddyfile.Unmarshaler   = (*TrustedProxies)(nil)
	_ caddyhttp.IPRangeSource = (*TrustedProxies)(nil)
)
