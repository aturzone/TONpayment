// Package tenant is the multi-tenant control plane: creating gateways (enforcing
// the cross-product wallet-uniqueness rule), issuing per-merchant API keys, and
// routing settlement webhooks to a gateway's own endpoints. It builds on the
// store.TenantStore contract and the existing auth/webhook primitives.
package tenant

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aturzone/TONpayment/internal/auth"
	"github.com/aturzone/TONpayment/internal/idgen"
	"github.com/aturzone/TONpayment/internal/store"
	"github.com/aturzone/TONpayment/internal/tonaddr"
)

// Service is the control plane for merchant gateways and API keys.
type Service struct {
	store   store.TenantStore
	testnet bool
	// notify, when set, receives link-lifecycle events ("created", "updated",
	// "deleted") for operator telemetry (the Telegram admin bot). Fire-and-
	// forget: it must never block and its absence changes nothing.
	notify func(action string, g store.Gateway)
}

func New(ts store.TenantStore, testnet bool) *Service {
	return &Service{store: ts, testnet: testnet}
}

// SetNotify installs the optional link-lifecycle event sink.
func (s *Service) SetNotify(fn func(action string, g store.Gateway)) { s.notify = fn }

func (s *Service) fireNotify(action string, g store.Gateway) {
	if s.notify != nil {
		s.notify(action, g)
	}
}

// Store exposes the underlying tenant store for read handlers (lists, lookups).
func (s *Service) Store() store.TenantStore { return s.store }

var (
	// ErrSlugTaken aliases the store error so a collision from either the pre-check
	// here or the unique index in the store maps to the same 409.
	ErrSlugTaken = store.ErrSlugTaken
	ErrSlugEmpty = errors.New("a gateway slug is required")
	// ErrSlugReserved is returned for a slug that would collide with a web route or a
	// brand name (dashboard, pay, api, ...), so a link can never shadow the app or
	// impersonate a reserved name.
	ErrSlugReserved = errors.New("that slug is reserved; choose another")
	// ErrInvalidInput marks oversized/invalid display fields (the control plane turns
	// it into a 400 instead of a 500).
	ErrInvalidInput = errors.New("invalid input")
)

const (
	maxDisplayNameRunes = 80
	maxBrandingBytes    = 8 * 1024
	maxContactBytes     = 2 * 1024
)

// validateGatewayFields bounds the free-form fields a merchant can store and the
// public page renders. Without caps a 1MB branding blob (or a megabyte-long name)
// would be stored and shipped to every visitor.
func validateGatewayFields(displayName string, branding, contact map[string]any) error {
	if len([]rune(displayName)) > maxDisplayNameRunes {
		return fmt.Errorf("%w: displayName is too long (max %d characters)", ErrInvalidInput, maxDisplayNameRunes)
	}
	if b, err := json.Marshal(branding); err == nil && len(b) > maxBrandingBytes {
		return fmt.Errorf("%w: branding is too large (max %d bytes)", ErrInvalidInput, maxBrandingBytes)
	}
	if b, err := json.Marshal(contact); err == nil && len(b) > maxContactBytes {
		return fmt.Errorf("%w: contact is too large (max %d bytes)", ErrInvalidInput, maxContactBytes)
	}
	return nil
}

// reservedSlugs are app routes and brand/operator names a merchant may not claim.
var reservedSlugs = map[string]struct{}{
	"dashboard": {}, "blog": {}, "pay": {}, "api": {}, "_next": {}, "static": {},
	"admin": {}, "about": {}, "terms": {}, "privacy": {}, "login": {}, "logout": {},
	"signup": {}, "signin": {}, "settings": {}, "support": {}, "help": {}, "assets": {},
	"public": {}, "favicon.ico": {}, "robots.txt": {}, "sitemap.xml": {},
	"manifest.webmanifest": {}, "icon.png": {}, "apple-icon.png": {},
	"tonconnect-manifest.json": {}, "healthz": {}, "readyz": {}, "version": {},
	"v1": {}, "www": {}, "donate": {}, "checkout": {}, "link": {}, "links": {},
	"merchants": {}, "tonpayment": {}, "toncoffee": {}, "atur": {}, "aturzone": {},
}

// NormalizeSlug lowercases and trims a slug, turning spaces into hyphens. It does
// NOT silently strip other characters: ValidateSlug rejects them, so a merchant
// sees why "café/../x" is not a usable link instead of getting a surprise rename.
func NormalizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.ReplaceAll(s, " ", "-")
}

// ValidateSlug enforces the public link namespace: URL-safe characters only, a
// sane length, and no reserved app/brand name.
func ValidateSlug(slug string) error {
	if slug == "" {
		return ErrSlugEmpty
	}
	if len(slug) < 3 || len(slug) > 40 {
		return store.ErrSlugInvalid
	}
	for _, r := range slug {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return store.ErrSlugInvalid
		}
	}
	if _, bad := reservedSlugs[slug]; bad {
		return ErrSlugReserved
	}
	return nil
}

// CreateGatewayInput carries the fields for a new link (donation or payment).
type CreateGatewayInput struct {
	MerchantID       string
	Kind             string // "donation" | "payment"; defaults to payment
	Slug             string
	DisplayName      string
	Branding         map[string]any
	Contact          map[string]any // PII for payment links (email, name); unverified
	ReceivingAddress string
}

// CreateGateway claims the receiving wallet for its product (donation XOR payment —
// a wallet hosts at most one) then creates the link. A wallet already used by the
// other product, or another link, is rejected with store.ErrWalletTaken (-> 409).
// If the insert fails the wallet claim is rolled back, so a failed create never
// leaves an orphan claim.
func (s *Service) CreateGateway(ctx context.Context, in CreateGatewayInput) (store.Gateway, error) {
	addr, err := tonaddr.Canonical(in.ReceivingAddress, s.testnet)
	if err != nil {
		return store.Gateway{}, fmt.Errorf("receivingAddress: %w", err)
	}
	kind := store.ProductPayment
	if in.Kind == store.ProductDonation {
		kind = store.ProductDonation
	}
	slug := NormalizeSlug(in.Slug)
	if err := ValidateSlug(slug); err != nil {
		return store.Gateway{}, err
	}
	if err := validateGatewayFields(in.DisplayName, in.Branding, in.Contact); err != nil {
		return store.Gateway{}, err
	}
	// Pre-check the slug for a clean error; the unique index is the real guard and
	// catches a race below. A tombstoned (released) slug is unavailable too.
	if reserved, err := s.store.IsSlugReserved(ctx, slug); err != nil {
		return store.Gateway{}, err
	} else if reserved {
		return store.Gateway{}, ErrSlugTaken
	}
	if _, ok, err := s.store.GetGatewayBySlug(ctx, slug); err != nil {
		return store.Gateway{}, err
	} else if ok {
		return store.Gateway{}, ErrSlugTaken
	}
	// Claim the wallet for this product before creating the link.
	if err := s.store.ClaimWallet(ctx, store.WalletOwner{Address: addr, Product: kind, OwnerID: in.MerchantID}); err != nil {
		return store.Gateway{}, err // ErrWalletTaken bubbles to a 409
	}
	g := store.Gateway{
		ID:               idgen.New("gw"),
		MerchantID:       in.MerchantID,
		Kind:             kind,
		Slug:             slug,
		DisplayName:      in.DisplayName,
		Branding:         in.Branding,
		Contact:          in.Contact,
		ReceivingAddress: addr,
		Active:           true,
		CreatedAt:        time.Now().UTC(),
	}
	if err := s.store.CreateGateway(ctx, g); err != nil {
		_ = s.store.ReleaseWallet(ctx, addr, in.MerchantID) // roll back the claim
		return store.Gateway{}, err
	}
	s.fireNotify("created", g)
	return g, nil
}

// UpdateGatewayPatch carries the optional, mutable fields of a gateway edit; a nil
// pointer / nil map leaves that field unchanged.
type UpdateGatewayPatch struct {
	Slug        *string
	Kind        *string
	DisplayName *string
	Branding    map[string]any
	Contact     map[string]any
	Active      *bool
}

// UpdateGateway applies a patch to an already-loaded, owned gateway: a slug change is
// normalized and checked for collisions; a kind change moves the wallet's product
// claim (the wallet still hosts exactly one link, keeping the cross-product registry
// consistent); display fields are set as given. The receiving wallet is never changed
// here — delete and re-create to move a link to a different wallet.
func (s *Service) UpdateGateway(ctx context.Context, g store.Gateway, p UpdateGatewayPatch) (store.Gateway, error) {
	oldSlug := g.Slug
	reservedOld := false
	if p.Slug != nil {
		slug := NormalizeSlug(*p.Slug)
		if err := ValidateSlug(slug); err != nil {
			return store.Gateway{}, err
		}
		if slug != g.Slug {
			if reserved, err := s.store.IsSlugReserved(ctx, slug); err != nil {
				return store.Gateway{}, err
			} else if reserved {
				return store.Gateway{}, ErrSlugTaken
			}
			if existing, ok, err := s.store.GetGatewayBySlug(ctx, slug); err != nil {
				return store.Gateway{}, err
			} else if ok && existing.ID != g.ID {
				return store.Gateway{}, ErrSlugTaken
			}
			// Tombstone the slug being released BEFORE the rename lands, so nobody can
			// claim it in the gap and intercept links that were already shared.
			if err := s.store.ReserveSlug(ctx, oldSlug, g.ID); err != nil {
				return store.Gateway{}, err
			}
			reservedOld = true
			g.Slug = slug
		}
	}
	if p.Kind != nil {
		kind := store.ProductPayment
		if *p.Kind == store.ProductDonation {
			kind = store.ProductDonation
		}
		if kind != g.Kind {
			if err := s.store.SetWalletProduct(ctx, g.ReceivingAddress, g.MerchantID, kind); err != nil {
				return store.Gateway{}, err
			}
			g.Kind = kind
		}
	}
	displayName := g.DisplayName
	if p.DisplayName != nil {
		displayName = *p.DisplayName
	}
	branding := g.Branding
	if p.Branding != nil {
		branding = p.Branding
	}
	contact := g.Contact
	if p.Contact != nil {
		contact = p.Contact
	}
	if err := validateGatewayFields(displayName, branding, contact); err != nil {
		return store.Gateway{}, err
	}
	g.DisplayName = displayName
	g.Branding = branding
	g.Contact = contact
	if p.Active != nil {
		g.Active = *p.Active
	}
	if err := s.store.UpdateGateway(ctx, g); err != nil {
		if reservedOld {
			_ = s.store.UnreserveSlug(ctx, oldSlug) // the rename did not happen
		}
		return store.Gateway{}, err // a slug race surfaces here as ErrSlugTaken
	}
	s.fireNotify("updated", g)
	return g, nil
}

// DeleteGateway removes a link and frees its wallet, so the merchant can create a new
// link of either kind on the same wallet.
func (s *Service) DeleteGateway(ctx context.Context, g store.Gateway) error {
	// Tombstone the slug first: after the link is gone its URL must not be claimable
	// by someone else and silently redirect its payers.
	if err := s.store.ReserveSlug(ctx, g.Slug, g.ID); err != nil {
		return err
	}
	if err := s.store.DeleteGateway(ctx, g.ID, g.ReceivingAddress, g.MerchantID); err != nil {
		_ = s.store.UnreserveSlug(ctx, g.Slug)
		return err
	}
	s.fireNotify("deleted", g)
	return nil
}

// IssuedKey is a freshly created key: the raw secret (shown once) and its record.
type IssuedKey struct {
	Raw string
	Key store.APIKey
}

// IssueAPIKey mints a new API key for a merchant. The raw secret is returned once
// and never stored; only its SHA-256 hash is persisted (so the DB lookup is not a
// timing oracle on the secret).
func (s *Service) IssueAPIKey(ctx context.Context, merchantID, mode, label string) (IssuedKey, error) {
	if mode != store.KeyModeTest {
		mode = store.KeyModeLive
	}
	raw, err := newKeySecret(mode)
	if err != nil {
		return IssuedKey{}, err
	}
	k := store.APIKey{
		ID:         idgen.New("ak"),
		MerchantID: merchantID,
		KeyHash:    auth.HashKey(raw),
		KeyPrefix:  keyPrefix(raw),
		Mode:       mode,
		Label:      label,
		CreatedAt:  time.Now().UTC(),
	}
	if err := s.store.CreateAPIKey(ctx, k); err != nil {
		return IssuedKey{}, err
	}
	return IssuedKey{Raw: raw, Key: k}, nil
}

// newKeySecret builds a key like "tpk_live_<32 url-safe chars>" (192-bit random).
func newKeySecret(mode string) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "tpk_" + mode + "_" + base64.RawURLEncoding.EncodeToString(b), nil
}

func keyPrefix(raw string) string {
	if len(raw) > 16 {
		return raw[:16]
	}
	return raw
}
