// Package httpx wires the HTTP API: router, middleware, and invoice handlers.
package httpx

import (
	"net/http"
	"time"

	"github.com/aturzone/TONpayment/internal/auth"
	"github.com/aturzone/TONpayment/internal/config"
	"github.com/aturzone/TONpayment/internal/service"
	"github.com/aturzone/TONpayment/internal/store"
	"github.com/aturzone/TONpayment/internal/tenant"
)

// Services holds the dependencies the handlers need. The multi-tenant fields are
// nil in single-tenant / OSS mode, where the server behaves exactly as before.
type Services struct {
	Cfg     *config.Config
	Service *service.Service

	// DB, when backed by Postgres, powers readiness (GET /readyz) and pool metrics
	// (GET /metrics). Nil for the in-memory store — readiness then just reports up.
	DB *store.Postgres

	// Multi-tenant (all nil/zero in single-tenant mode):
	Auth          auth.Authenticator // data-plane authenticator; defaults to SingleKeyAuth
	AuthSvc       *auth.Service      // ton_proof sign-in (challenge/verify)
	Tenant        store.TenantStore  // tenant reads (scoped invoices, gateways, fee)
	TenantSvc     *tenant.Service    // control-plane writes (gateways, keys, webhooks)
	SessionSecret []byte             // verifies merchant session tokens
	SecretKey     []byte             // encrypts webhook signing secrets at rest
}

type api struct {
	s       Services
	limiter *rateLimiter
	// Public-donation quotas: one bucket per client IP+slug and one per slug, so a
	// single donor (or a rotating-IP bot) cannot fill a merchant's pending set.
	donateIP   *rateLimiter
	donateSlug *rateLimiter
}

// perMinute converts a quota expressed per minute into the token bucket's
// tokens-per-second rate/burst pair. A non-positive value disables the quota only
// when zero; negative values are treated as the default by the caller.
func perMinute(n int) (rate, burst float64) {
	if n <= 0 {
		return 0, 0
	}
	return float64(n) / 60, float64(n)
}

// NewServer builds the configured *http.Server.
func NewServer(s Services) *http.Server {
	// Default the data-plane authenticator to the single-key gate, preserving exact
	// single-tenant behavior when no multi-tenant Authenticator is injected.
	if s.Auth == nil {
		s.Auth = auth.SingleKeyAuth{Key: s.Cfg.CreateAPIKey}
	}
	rps, burst := s.Cfg.RateLimitRPS, s.Cfg.RateLimitBurst
	if rps <= 0 || burst <= 0 {
		rps, burst = 5, 40
	}
	ipRate, ipBurst := perMinute(s.Cfg.DonatePerIPPerMin)
	if ipRate == 0 {
		ipRate, ipBurst = perMinute(6)
	}
	slugRate, slugBurst := perMinute(s.Cfg.DonatePerSlugPerMin)
	if slugRate == 0 {
		slugRate, slugBurst = perMinute(30)
	}
	a := &api{
		s:          s,
		limiter:    newRateLimiter(rps, burst, s.Cfg.TrustProxy),
		donateIP:   newRateLimiter(ipRate, ipBurst, s.Cfg.TrustProxy),
		donateSlug: newRateLimiter(slugRate, slugBurst, s.Cfg.TrustProxy),
	}

	mux := http.NewServeMux()
	a.routes(mux)

	handler := chain(mux,
		recoverMW,
		requestID,
		logger,
		securityHeaders(s.Cfg.IsProd()),
		cors(s.Cfg.AllowedOrigins),
	)

	return &http.Server{
		Addr:              s.Cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func (a *api) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", a.healthz)
	// /version is public on purpose: a deploy script (and a person) must be able to
	// confirm which commit is live without database or admin credentials.
	mux.HandleFunc("GET /version", a.version)
	// Liveness vs readiness: /healthz says the process is up; /readyz also checks the
	// database, so an orchestrator/proxy can stop routing to an instance whose DB is
	// down. /metrics exposes pool + pending depth, gated by the admin token.
	mux.HandleFunc("GET /readyz", a.readyz)
	mux.HandleFunc("GET /metrics", a.metrics)

	// Every /v1/invoices endpoint shares the same auth gate: an invoice ID is an
	// unguessable token, not an authorization, so reads are gated too — no
	// unauthenticated IDOR on metadata and no unauthenticated, status-triggered
	// toncenter round-trips. Create + status are also rate-limited because they do
	// real work. The auth wrapper resolves the Principal (single-key -> empty
	// principal; per-merchant key -> merchant scope) and stashes it for the handler.
	mux.Handle("POST /v1/invoices", a.limiter.wrap(a.auth(a.createInvoice)))
	mux.Handle("GET /v1/invoices/{id}", a.auth(a.getInvoice))
	mux.Handle("GET /v1/invoices/{id}/status", a.limiter.wrap(a.auth(a.invoiceStatus)))
	mux.Handle("GET /v1/invoices/{id}/qr", a.auth(a.invoiceQR))

	// Multi-tenant control plane + public checkout endpoints, only when enabled.
	if a.s.AuthSvc != nil {
		a.mtRoutes(mux)
	}
}

// auth wraps a handler so it authenticates via the configured Authenticator and
// stashes the resulting Principal in the request context. In single-tenant mode
// SingleKeyAuth yields an empty Principal (open when no key is set, or a
// constant-time key check) — exactly today's behavior.
func (a *api) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := a.s.Auth.Authenticate(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid or missing API key")
			return
		}
		next(w, withPrincipal(r, p))
	}
}

func (a *api) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service": "tonpayment",
		"version": a.s.Cfg.Version,
		"env":     a.s.Cfg.Env,
	})
}

func (a *api) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"service": "tonpayment",
	})
}
