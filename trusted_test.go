package ingressguard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/honest-hosting/caddy-ingress-guard/bundle"
	"github.com/honest-hosting/caddy-ingress-guard/bundle/bundlepb"
)

// trustedPeer marks req as coming from one of the server's trusted_proxies, as Caddy's
// PrepareRequest does.
func trustedPeer(req *http.Request) *http.Request {
	vars := map[string]any{caddyhttp.TrustedProxyVarKey: true}
	return req.WithContext(context.WithValue(req.Context(), caddyhttp.VarsCtxKey, vars))
}

// newDCFixture is a site-mode fixture that also accepts layer:dc:d1.
func newDCFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	cfg := *f.rt.cfg.Load()
	cfg.targets = map[string]bool{"layer:global": true, "layer:dc:d1": true, "site:s1": true}
	f.rt.configure(&cfg)
	return f
}

func (f *fixture) trustedBundle(t *testing.T, target string, cidrs ...string) []byte {
	t.Helper()
	return f.signed(t, target,
		bundle.SectionInput{Name: bundle.SectionTrustedProxies, Required: true,
			Body: &bundlepb.TrustedProxiesSection{Cidrs: cidrs}})
}

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		p, err := caddyhttp.CIDRExpressionToPrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func trustedSource(t *testing.T, app *App, fallback ...string) *TrustedProxies {
	t.Helper()
	tp := &TrustedProxies{Fallback: fallback, app: app}
	for _, s := range fallback {
		p, err := caddyhttp.CIDRExpressionToPrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		tp.fallback = append(tp.fallback, p)
	}
	return tp
}

// DR-15: the layer:dc bundle's list replaces the fallback once active; before that (and without
// the app) the fallback applies.
func TestTrustedProxiesFromDCLayer(t *testing.T) {
	f := newDCFixture(t)
	app := &App{rt: f.rt, Mode: ModeSite}
	src := trustedSource(t, app, "203.0.113.9")
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	if got := src.GetIPRanges(req); !slices.Equal(got, prefixes(t, "203.0.113.9")) {
		t.Fatalf("before any bundle: %v, want the fallback", got)
	}
	if res := f.rt.Submit(f.trustedBundle(t, "layer:dc:d1", "10.0.0.0/24", " 192.0.2.7 ")); !res.ack.GetAccepted() {
		t.Fatalf("dc bundle rejected: %s", res.ack.GetDetail())
	}
	want := prefixes(t, "10.0.0.0/24", "192.0.2.7")
	if got := src.GetIPRanges(req); !slices.Equal(got, want) {
		t.Fatalf("with layer:dc: %v, want %v", got, want)
	}
	// A later site push keeps the DC list.
	if res := f.rt.Submit(f.bundle(t, "site:s1", probeA)); !res.ack.GetAccepted() {
		t.Fatal(res.ack.GetDetail())
	}
	if got := src.GetIPRanges(req); !slices.Equal(got, want) {
		t.Fatalf("after a site push: %v, want %v", got, want)
	}
	// An empty list falls back rather than trusting nothing new.
	if res := f.rt.Submit(f.trustedBundle(t, "layer:dc:d1")); !res.ack.GetAccepted() {
		t.Fatal(res.ack.GetDetail())
	}
	if got := src.GetIPRanges(req); !slices.Equal(got, prefixes(t, "203.0.113.9")) {
		t.Fatalf("empty dc list: %v, want the fallback", got)
	}

	// Module present but off: no app, fallback only.
	off := trustedSource(t, nil, "198.51.100.0/24")
	if got := off.GetIPRanges(req); !slices.Equal(got, prefixes(t, "198.51.100.0/24")) {
		t.Fatalf("no app: %v", got)
	}
}

func TestTrustedProxiesRejects(t *testing.T) {
	f := newDCFixture(t)
	if res := f.rt.Submit(f.trustedBundle(t, "layer:dc:d1", "10.0.0.0/24")); !res.ack.GetAccepted() {
		t.Fatal(res.ack.GetDetail())
	}
	active := f.rt.snapshot()
	for _, c := range []struct {
		target string
		cidrs  []string
		reason string
	}{
		{"site:s1", []string{"10.0.0.1"}, bundle.ReasonUnsupportedSection},
		{"layer:global", []string{"10.0.0.1"}, bundle.ReasonUnsupportedSection},
		{"layer:dc:d1", []string{"not-an-ip"}, bundle.ReasonBadPayload},
		{"layer:dc:d1", []string{"0.0.0.0/0"}, bundle.ReasonBadPayload},
		{"layer:dc:d1", []string{"::/0"}, bundle.ReasonBadPayload},
	} {
		res := f.rt.Submit(f.trustedBundle(t, c.target, c.cidrs...))
		if res.ack.GetAccepted() || res.ack.GetReason() != c.reason {
			t.Errorf("%s %v: accepted=%v reason=%q, want %q", c.target, c.cidrs, res.ack.GetAccepted(), res.ack.GetReason(), c.reason)
		}
	}
	if f.rt.snapshot() != active {
		t.Fatal("a rejected bundle replaced the active snapshot")
	}
}

// Site mode takes the request ID header only from a trusted proxy (the ingress tier).
func TestTxIDHeaderSiteModeTrustedOnly(t *testing.T) {
	f := newFixture(t)
	f.rt.Submit(f.bundle(t, "site:s1", probeA))
	h, _ := testHandler(&App{rt: f.rt, Mode: ModeSite, TxIDHeader: "X-HH-Request-ID"}, nil)

	for _, c := range []struct {
		name    string
		trusted bool
		want    bool
	}{{"trusted peer", true, true}, {"untrusted peer", false, false}} {
		req := httptest.NewRequest(http.MethodGet, "/__hh_probe_a", nil)
		if c.trusted {
			req = trustedPeer(req)
		}
		req.Header.Set("X-HH-Request-ID", "forged-or-real-1")
		res := run(t, h, req, caddy.NewReplacer(), okHandler)
		var he caddyhttp.HandlerError
		if !errors.As(res.err, &he) {
			t.Fatalf("%s: not blocked: %v", c.name, res.err)
		}
		if got := he.ID == "forged-or-real-1"; got != c.want {
			t.Errorf("%s: error ID %q (header used=%v, want %v)", c.name, he.ID, got, c.want)
		}
	}
}

func TestTrustedProxiesCaddyfile(t *testing.T) {
	tp := &TrustedProxies{}
	if err := tp.UnmarshalCaddyfile(caddyfile.NewTestDispenser(`ingress_guard 10.0.0.1 10.1.0.0/16`)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tp.Fallback, []string{"10.0.0.1", "10.1.0.0/16"}) {
		t.Fatalf("fallback %v", tp.Fallback)
	}
	empty := &TrustedProxies{}
	if err := empty.UnmarshalCaddyfile(caddyfile.NewTestDispenser(`ingress_guard`)); err != nil || len(empty.Fallback) != 0 {
		t.Fatalf("empty: %v %v", err, empty.Fallback)
	}
}

// Root keys: pairs on one line (a single env placeholder carrying two overlapping roots).
func TestCaddyfileRootKeyPairs(t *testing.T) {
	v, err := parseGlobalOption(caddyfile.NewTestDispenser(`ingress_guard {
		root_key r1 AAAA r2 BBBB
		root_key r3 CCCC
	}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	var app App
	if err := json.Unmarshal(v.(httpcaddyfile.App).Value, &app); err != nil {
		t.Fatal(err)
	}
	if len(app.RootKeys) != 3 || app.RootKeys["r2"] != "BBBB" || app.RootKeys["r3"] != "CCCC" {
		t.Fatalf("root keys %v", app.RootKeys)
	}
	if _, err := parseGlobalOption(caddyfile.NewTestDispenser("ingress_guard {\n\troot_key r1 AAAA r2\n}"), nil); err == nil {
		t.Fatal("an odd argument count must fail")
	}
}
