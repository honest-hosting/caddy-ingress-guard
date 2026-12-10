# caddy-ingress-guard

A Caddy module that enforces signed policy bundles. A local agent pushes each bundle to the
module's loopback endpoint; the module verifies it, builds a new WAF instance in the background
and swaps it in atomically, without a Caddy reload.

> **Status:** multi mode runs on HH's central ingress (hh-security Phase 03). Site mode
> (FrankenWP) is being rolled out in Phase 04. The access-stage controls (rate limits, geo/IP)
> aren't implemented yet (Phase 09).

## Pieces

| Path | What |
|---|---|
| `proto/ingressguard/v1/bundle.proto` | The bundle format: the module's public contract |
| `bundle/` | Build, sign and verify bundles (producers and the module share it) |
| `app.go`, `runtime.go`, `compose.go`, `push.go` | The `ingress_guard` Caddy app: state kept across reloads, verification, layer composition, push endpoint |
| `handler.go` | The `ingress_guard` HTTP handler (`access` and `inspect` stages) |
| `trusted.go` | The `ingress_guard` `http.ip_sources` module: trusted proxies from the `layer:dc` bundle |
| `cmd/ingress-guard-bundle` | Keys, keysets, bundles, push, and the S2 load tools (`flip`, `junk`) |

## Caddyfile

```caddyfile
{
	order ingress_guard_access before sidekick
	order ingress_guard_inspect before php_server

	ingress_guard {
		mode site
		target layer:global layer:dc:{$NOMAD_DC} site:{$INGRESS_GUARD_SITE_UUID}
		root_key root <base64 Ed25519 public key>
		push_listen 127.0.0.1:2020
		tx_id_header X-HH-Request-ID
		tenant_identity {$INGRESS_GUARD_TENANT_UUID}
	}

	servers {
		trusted_proxies ingress_guard {$CADDY_TRUSTED_PROXIES}
		client_ip_headers X-Real-IP
		trusted_proxies_strict
	}
}
```

- **Modes:** `site` (FrankenWP), `multi` (ingress tier, `ingress:<pool>`), `static` (rules from
  `static_directives` / `static_file`, no push endpoint).
- **`stale_bootstrap`:** accepts an expired bundle when nothing is active for its target (the
  ingress agent's last-known-good). Never enable it where tenant code runs.
- **Multi mode:** `site_identity` / `tenant_identity` (placeholders; a request with no site
  identity is passed through uninspected and counted in `ingress_guard_no_identity_total`), and
  `force_mode detect` (break-glass: all bundle-driven enforcement becomes detection-only; refused
  in site mode).
- **`tx_id_header <header>`:** the WAF transaction ID (and a block's `{http.error.id}`) comes from
  this request header, else Caddy's `{http.request.uuid}`. In site mode the header is used only
  when the peer is one of the server's trusted proxies.
- **`tenant_identity`:** labels WAF event lines with the tenant. In site mode it is usually a
  literal from the environment.
- **`trusted_proxies ingress_guard [<ranges...>]`** (server option): the trusted proxies come from
  the active `layer:dc` bundle's `trusted_proxies` section, which replaces the ranges given here.
  The ranges apply until then, and always when the `ingress_guard` app isn't configured, so one
  Caddyfile works with the module on or off. Only `layer:dc` bundles may carry the section, and a
  `/0` entry is rejected.
- **Handler static rules:** `ingress_guard_inspect { static_file <path> | static_directives <seclang> }`
  gives one handler its own rules, beside any app mode (e.g. manual routes next to multi mode).
- **Blocks** are returned as Caddy errors (`handle_errors` renders them); each matched or blocked
  transaction is one `waf event` line on the `http.handlers.ingress_guard.event` logger.

## Push endpoint

- `PUT /v1/bundle` with a `SignedBundle` body; the response is an `Ack`.
- `GET /v1/status`.
- Loopback only; 10 requests/s, burst 20. Send `Accept: application/json` for JSON.
- Verification order: size → target → sequence → keyset and signature → time → payload hash →
  decompress → sections → build → swap. A rejected or failed bundle leaves the active one in
  place.

## Build

```bash
make vet test        # vet both build-tag variants; unit tests
make caddy           # bin/caddy (Caddy 2.11.7 + module)
make caddy-panic     # with -tags ingressguard_panicinject (S2)
make caddy-race      # with the race detector (S2)
make tool            # bin/ingress-guard-bundle
make proto           # regenerate bundle/bundlepb
```

`ModuleVersion` (acks, `min_module_version`) comes from the binary's build info, so an xcaddy
build of a tag reports that tag; `-ldflags -X ...ModuleVersion=` overrides it, and a local checkout
reports `v0.0.0-dev`.

The module requires Go 1.26 (Caddy 2.11.7). Builds pin their toolchain; they must not inherit a
floating builder Go.
