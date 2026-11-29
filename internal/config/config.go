// Package config is the single source of truth for runtime configuration. All
// values come from TON_*-prefixed environment variables; there are no secrets to
// generate and nothing is read from disk.
package config

import (
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr           string
	Env            string // "dev" or "prod"
	AllowedOrigins []string

	// Storage: Postgres if DatabaseURL is set, else in-memory/JSON under DataDir.
	DatabaseURL string
	DataDir     string

	// TrustProxy: honor X-Forwarded-For for client-IP (rate-limit) keying. Only
	// enable when actually behind a trusted reverse proxy.
	TrustProxy bool

	// Payments (all public, safe values).
	TONReceiving string
	TONAPIBase   string
	TONAPIKey    string
	Network      string // "mainnet" (default) or "testnet" — rejects wrong-network payTo

	// Invoicing.
	DefaultTTL   time.Duration
	CreateAPIKey string // if set, POST /v1/invoices requires this key

	// Resource bounds (0 = unlimited for the pending caps).
	MaxTTL            time.Duration
	MaxPending        int
	MaxPendingPerAddr int

	// Background poller.
	PollEnabled     bool
	PollInterval    time.Duration
	PollConcurrency int
	// PollMaxAddresses caps how many receiving addresses one poll tick verifies, so a
	// backlog is worked through fairly instead of one tick trying to scan everything
	// (and starving settlement for everyone else). 0 = unlimited.
	PollMaxAddresses int

	// Webhook (optional).
	WebhookURL    string
	WebhookSecret string

	// Multi-tenant mode (the hosted gateway platform). Off by default so the engine
	// runs exactly as before for single-tenant/OSS self-hosters. When on, requires a
	// database (no file store) and a session secret.
	Multitenant   bool
	SessionSecret string   // HMAC secret for merchant session tokens (required in MT mode)
	AuthDomains   []string // allowed ton_proof domains, e.g. tonpayment.net
	AdminWallets  []string // wallets granted platform-admin via ton_proof
	AdminToken    string   // optional bearer token for admin (self-host fallback)
	RedisURL      string   // optional: distributed rate-limit / future queue

	// Poller sharding: split pending invoices across replicas by address hash so N
	// pollers don't all re-verify every invoice. Default 0/1 = "this poller handles
	// everything" (today's behavior).
	PollerShardIndex int
	PollerShardCount int

	// TONCenterRPS is the even-paced upstream read budget (requests/second) shared by
	// the poller and on-demand status checks, so a backlog of pending invoices can
	// never burst past toncenter's rate limit and trigger 429s. Free toncenter is
	// ~1 rps; raise it (e.g. 10) once TON_API_KEY is set. 0 disables client pacing.
	TONCenterRPS float64

	// DBMaxConns caps the Postgres connection pool. 0 keeps the pgx default
	// (max(4, NumCPU)), which starves handlers under concurrent load on small hosts.
	DBMaxConns int

	// HTTP abuse bounds. RateLimit* is the per-client-IP token bucket on the work
	// endpoints; Donate* are the public-donation quotas (an unauthenticated donor
	// can create invoices, so it needs its own ceiling on top of the generic one).
	RateLimitRPS        float64
	RateLimitBurst      float64
	DonatePerIPPerMin   int
	DonatePerSlugPerMin int

	// ExpiryGrace is how long an expired invoice is still checked on-chain, so a
	// payment that landed just before expiry is still credited. Past the grace the
	// invoice expires without a network read, so the poller stops paying toncenter
	// for invoices nobody can settle anymore (default 1h).
	ExpiryGrace time.Duration

	// Version is reported by GET /version so a deployment can be verified
	// (the deploy pipeline sets TON_VERSION to the deployed commit).
	Version string

	// Telegram ADMIN bot (optional; requires multi-tenant mode + Postgres).
	// The bot long-polls getUpdates — never set a Telegram webhook on this
	// token. Enrollment is allow-listed by phone number; the group is bound
	// via /setup (or pinned with TelegramChatID). See internal/telegrambot.
	//
	// Phone format: international digits, e.g. +989154869715. A 0-leading
	// 11-digit entry is interpreted as an Iranian national number (0X… → 98X…);
	// numbers from other countries must be given in international form.
	TelegramToken       string   // TON_TELEGRAM_BOT_TOKEN; empty = bot off
	TelegramAdminPhones []string // TON_TELEGRAM_ADMIN_PHONES (comma-separated)
	TelegramChatID      int64    // TON_TELEGRAM_CHAT_ID (optional pin)
	// AppURL is the public web app origin used by public Telegram menu buttons
	// (TON_APP_URL). Must be https for web_app buttons.
	AppURL string
}

// TelegramEnabled reports whether the admin bot should run.
func (c *Config) TelegramEnabled() bool {
	return c.TelegramToken != "" && len(c.TelegramAdminPhones) > 0
}

// IsMultitenant reports whether the hosted multi-tenant platform is enabled.
func (c *Config) IsMultitenant() bool { return c.Multitenant }

func (c *Config) IsProd() bool { return c.Env == "prod" || c.Env == "production" }

// IsTestnet reports whether the service targets TON testnet (default: mainnet).
func (c *Config) IsTestnet() bool { return strings.EqualFold(c.Network, "testnet") }

// Load reads configuration from the environment, applying sensible defaults.
func Load() *Config {
	c := &Config{
		Addr:                firstNonEmpty(os.Getenv("TON_HTTP_ADDR"), portAddr(os.Getenv("PORT")), ":8080"),
		Env:                 getenv("TON_ENV", "dev"),
		DatabaseURL:         os.Getenv("TON_DATABASE_URL"),
		DataDir:             getenv("TON_DATA_DIR", "data"),
		TrustProxy:          boolDef(os.Getenv("TON_TRUST_PROXY"), false),
		TONReceiving:        os.Getenv("TON_RECEIVING_ADDRESS"),
		TONAPIBase:          getenv("TON_API_BASE", "https://toncenter.com/api/v2"),
		TONAPIKey:           os.Getenv("TON_API_KEY"),
		Network:             getenv("TON_NETWORK", "mainnet"),
		DefaultTTL:          time.Duration(atoiDef(os.Getenv("TON_DEFAULT_TTL_SECONDS"), 900)) * time.Second,
		CreateAPIKey:        os.Getenv("TON_CREATE_API_KEY"),
		MaxTTL:              time.Duration(atoiDef(os.Getenv("TON_MAX_TTL_SECONDS"), 86400)) * time.Second,
		MaxPending:          atoiDef(os.Getenv("TON_MAX_PENDING"), 10000),
		MaxPendingPerAddr:   atoiDef(os.Getenv("TON_MAX_PENDING_PER_ADDRESS"), 200),
		PollEnabled:         boolDef(os.Getenv("TON_POLL_ENABLED"), true),
		PollInterval:        time.Duration(atoiDef(os.Getenv("TON_POLL_INTERVAL_SECONDS"), 10)) * time.Second,
		PollConcurrency:     atoiDef(os.Getenv("TON_POLL_CONCURRENCY"), 4),
		PollMaxAddresses:    atoiDef(os.Getenv("TON_POLL_MAX_ADDRESSES"), 200),
		WebhookURL:          os.Getenv("TON_WEBHOOK_URL"),
		WebhookSecret:       os.Getenv("TON_WEBHOOK_SECRET"),
		Multitenant:         boolDef(os.Getenv("TON_MULTITENANT"), false),
		SessionSecret:       os.Getenv("TON_SESSION_SECRET"),
		AdminToken:          os.Getenv("TON_ADMIN_TOKEN"),
		RedisURL:            os.Getenv("TON_REDIS_URL"),
		PollerShardIndex:    atoiDef(os.Getenv("TON_POLLER_SHARD_INDEX"), 0),
		PollerShardCount:    atoiDef(os.Getenv("TON_POLLER_SHARD_COUNT"), 1),
		TONCenterRPS:        floatDef(os.Getenv("TON_TONCENTER_RPS"), 1.0),
		DBMaxConns:          atoiDef(os.Getenv("TON_DB_MAX_CONNS"), 10),
		RateLimitRPS:        floatDef(os.Getenv("TON_RATE_LIMIT_RPS"), 5),
		RateLimitBurst:      floatDef(os.Getenv("TON_RATE_LIMIT_BURST"), 40),
		DonatePerIPPerMin:   atoiDef(os.Getenv("TON_DONATE_PER_IP_PER_MIN"), 6),
		DonatePerSlugPerMin: atoiDef(os.Getenv("TON_DONATE_PER_SLUG_PER_MIN"), 10),
		ExpiryGrace:         time.Duration(atoiDef(os.Getenv("TON_EXPIRY_GRACE_SECONDS"), 3600)) * time.Second,
		Version:             getenv("TON_VERSION", "dev"),
	}
	c.AllowedOrigins = splitTrim(getenv("TON_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:4173"))
	c.AuthDomains = splitTrim(os.Getenv("TON_AUTH_DOMAINS"))
	c.AdminWallets = splitTrim(os.Getenv("TON_ADMIN_WALLETS"))
	c.TelegramToken = os.Getenv("TON_TELEGRAM_BOT_TOKEN")
	c.TelegramAdminPhones = splitTrim(os.Getenv("TON_TELEGRAM_ADMIN_PHONES"))
	c.TelegramChatID = int64Def(os.Getenv("TON_TELEGRAM_CHAT_ID"), 0)
	c.AppURL = getenv("TON_APP_URL", "https://tonpayment.net")
	return c
}

// int64Def parses a 64-bit integer env value (Telegram supergroup ids are
// large negatives like -1001234567890), warning loudly on a malformed value
// instead of silently zeroing a security-relevant pin.
func int64Def(s string, def int64) int64 {
	if s == "" {
		return def
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	log.Printf("WARNING: ignoring unparsable int64 env value %q", s)
	return def
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func portAddr(p string) string {
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, ":") {
		return p
	}
	return ":" + p
}

func atoiDef(s string, def int) int {
	if s == "" {
		return def
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}

func floatDef(s string, def float64) float64 {
	if s == "" {
		return def
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return def
}

func boolDef(s string, def bool) bool {
	if s == "" {
		return def
	}
	if b, err := strconv.ParseBool(s); err == nil {
		return b
	}
	return def
}

func splitTrim(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
