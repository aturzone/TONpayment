package httpx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aturzone/TONpayment/internal/auth"
	"github.com/aturzone/TONpayment/internal/config"
	"github.com/aturzone/TONpayment/internal/secure"
	"github.com/aturzone/TONpayment/internal/service"
	"github.com/aturzone/TONpayment/internal/store"
	"github.com/aturzone/TONpayment/internal/tenant"
	"github.com/aturzone/TONpayment/internal/tonaddr"
)

const testSessionSecret = "test-session-secret-key-1234"

// newMTServer builds a fully wired multi-tenant server against the disposable test
// Postgres (skips when TON_TEST_DATABASE_URL is unset). ton_proof's crypto is unit
// tested in the auth package; here we mint session tokens directly to exercise the
// control plane, data plane, scoping and checkout over real HTTP.
func newMTServer(t *testing.T) (*http.Server, *store.Postgres) {
	t.Helper()
	return newMTServerFee(t, 0, "")
}

// newMTServerFee is newMTServer with a platform fee configured (bps, wallet).
func newMTServerFee(t *testing.T, feeBps int, feeWallet string) (*http.Server, *store.Postgres) {
	t.Helper()
	url := os.Getenv("TON_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set TON_TEST_DATABASE_URL to run the multi-tenant HTTP test")
	}
	pg, err := store.NewPostgres(context.Background(), url, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.MigrateTenant(context.Background()); err != nil {
		t.Fatal(err)
	}
	secret := []byte(testSessionSecret)
	svc := service.New(pg, paidVerifier{}, "", 15*time.Minute, nil)
	svcs := Services{
		Cfg:           &config.Config{Env: "dev", Multitenant: true},
		Service:       svc,
		Auth:          auth.TenantKeyAuth{Store: pg},
		AuthSvc:       &auth.Service{Store: pg, SessionSecret: secret, Domains: map[string]bool{"tonpayment.net": true}},
		Tenant:        pg,
		TenantSvc:     tenant.New(pg, false),
		SessionSecret: secret,
		SecretKey:     secure.Key(testSessionSecret, "webhook-secrets"),
	}
	if feeBps > 0 {
		svc.SetFee(feeBps, feeWallet)
	}
	return NewServer(svcs), pg
}

// makeMerchant creates a merchant with a fresh random wallet and returns its id,
// wallet, and a valid session token.
func makeMerchant(t *testing.T, pg *store.Postgres) (id, wallet, token string) {
	t.Helper()
	var h [32]byte
	if _, err := rand.Read(h[:]); err != nil {
		t.Fatal(err)
	}
	wallet = tonaddr.Address{Workchain: 0, Hash: h, Bounceable: false}.Friendly(false)
	id = "mer_t_" + hex.EncodeToString(h[:6])
	m := store.Merchant{ID: id, Wallet: wallet, Status: store.MerchantActive, CreatedAt: time.Now().UTC()}
	if err := pg.CreateMerchant(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	token = auth.SignSession([]byte(testSessionSecret), auth.Claims{
		MerchantID: id, Wallet: wallet, IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	return id, wallet, token
}

func req(srv *http.Server, method, path, token, apiKey, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if apiKey != "" {
		r.Header.Set("X-API-Key", apiKey)
	}
	srv.Handler.ServeHTTP(rec, r)
	return rec
}

func jsonField(t *testing.T, rec *httptest.ResponseRecorder, key string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %s: %v (body=%s)", key, err, rec.Body.String())
	}
	s, _ := m[key].(string)
	return s
}

func TestMultiTenantFlow(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	slug := "t-shop-" + randHex(t)

	_, wallet, token := makeMerchant(t, pg)

	// sign-in endpoints exist: challenge issues a payload
	if rec := req(srv, "POST", "/v1/auth/challenge", "", "", ""); rec.Code != http.StatusOK || jsonField(t, rec, "payload") == "" {
		t.Fatalf("challenge: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// verify with an unknown nonce / bad proof is rejected (401)
	badVerify := `{"address":"` + wallet + `","proof":{"timestamp":` + nowStr() + `,"domain":{"value":"tonpayment.net"},"payload":"nope","signature":"AAAA"}}`
	if rec := req(srv, "POST", "/v1/auth/verify", "", "", badVerify); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad verify: code=%d, want 401 (body=%s)", rec.Code, rec.Body.String())
	}

	// create a gateway (receiving address defaults to the login wallet)
	gwBody := `{"slug":"` + slug + `","displayName":"Test Shop","branding":{"primary":"#0098ea"}}`
	rec := req(srv, "POST", "/v1/gateways", token, "", gwBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create gateway: code=%d body=%s", rec.Code, rec.Body.String())
	}
	gatewayID := jsonField(t, rec, "id")
	if gatewayID == "" {
		t.Fatal("no gateway id")
	}

	// the same wallet cannot host a second gateway (cross-product/duplicate -> 409)
	if rec := req(srv, "POST", "/v1/gateways", token, "", `{"slug":"`+slug+`-2","displayName":"x"}`); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate-wallet gateway: code=%d, want 409 (body=%s)", rec.Code, rec.Body.String())
	}

	// mint an API key
	rec = req(srv, "POST", "/v1/keys", token, "", `{"mode":"live","label":"default"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create key: code=%d body=%s", rec.Code, rec.Body.String())
	}
	apiKey := jsonField(t, rec, "key")
	if !strings.HasPrefix(apiKey, "tpk_live_") {
		t.Fatalf("unexpected key format: %q", apiKey)
	}

	// create an invoice for the gateway using the API key
	rec = req(srv, "POST", "/v1/invoices", "", apiKey, `{"gatewayId":"`+gatewayID+`","amountNano":2500000000}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create invoice: code=%d body=%s", rec.Code, rec.Body.String())
	}
	invID := jsonField(t, rec, "id")
	if invID == "" {
		t.Fatal("no invoice id")
	}

	// creating an invoice without a gatewayId is a 400 in multi-tenant mode
	if rec := req(srv, "POST", "/v1/invoices", "", apiKey, `{"amountNano":1000000000}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invoice without gateway: code=%d, want 400", rec.Code)
	}

	// scoped read with the owning key
	if rec := req(srv, "GET", "/v1/invoices/"+invID, "", apiKey, ""); rec.Code != http.StatusOK {
		t.Fatalf("scoped get: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// public checkout returns the invoice + gateway branding + fee
	rec = req(srv, "GET", "/v1/checkout/"+invID, "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("checkout: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var co map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &co)
	if co["invoice"] == nil || co["gateway"] == nil || co["fee"] == nil {
		t.Fatalf("checkout missing fields: %s", rec.Body.String())
	}

	// a DIFFERENT merchant's key cannot read the first merchant's invoice (404, no leak)
	_, _, token2 := makeMerchant(t, pg)
	rec = req(srv, "POST", "/v1/keys", token2, "", `{}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create key 2: code=%d body=%s", rec.Code, rec.Body.String())
	}
	apiKey2 := jsonField(t, rec, "key")
	if rec := req(srv, "GET", "/v1/invoices/"+invID, "", apiKey2, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant read: code=%d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}

	// donation link: the second merchant creates a donation-kind link, and the
	// public donate endpoint mints a tip invoice for it.
	donSlug := "t-tips-" + randHex(t)
	if rec := req(srv, "POST", "/v1/gateways", token2, "", `{"kind":"donation","slug":"`+donSlug+`","displayName":"Tip Jar","contact":{"email":"x@y.z"}}`); rec.Code != http.StatusCreated {
		t.Fatalf("create donation link: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// public link view exposes kind but never contact (PII)
	rec = req(srv, "GET", "/v1/link/"+donSlug, "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("public link: code=%d body=%s", rec.Code, rec.Body.String())
	}
	var lv map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &lv)
	if lv["kind"] != "donation" || lv["contact"] != nil {
		t.Fatalf("public link view wrong (leaks contact?): %s", rec.Body.String())
	}
	// public donate mints a tip invoice
	if rec := req(srv, "POST", "/v1/donate/"+donSlug, "", "", `{"amountNano":500000000}`); rec.Code != http.StatusCreated || jsonField(t, rec, "id") == "" {
		t.Fatalf("donate: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// donating to a payment-kind slug is 404 (not a donation link)
	if rec := req(srv, "POST", "/v1/donate/"+slug, "", "", `{"amountNano":1000000}`); rec.Code != http.StatusNotFound {
		t.Fatalf("donate to payment slug: code=%d, want 404", rec.Code)
	}

	// session-protected route rejects a missing token
	if rec := req(srv, "GET", "/v1/me", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session: code=%d, want 401", rec.Code)
	}
	// and accepts a valid one
	if rec := req(srv, "GET", "/v1/me", token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("me: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func randHex(t *testing.T) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func nowStr() string {
	return strconv.FormatInt(time.Now().Unix(), 10)
}

// TestGatewayUpdateDeleteAndWalletRelease covers the full link-management lifecycle
// the dashboard now exposes: rename the slug, change the kind in place (which moves
// the wallet's product claim), reject a colliding slug, block a cross-tenant delete,
// and — crucially — free the wallet on delete so a new link can take its place.
func TestGatewayUpdateDeleteAndWalletRelease(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, _, token := makeMerchant(t, pg)

	slug := "life-" + randHex(t)
	rec := req(srv, "POST", "/v1/gateways", token, "", `{"kind":"donation","slug":"`+slug+`","displayName":"My Tips"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	gid := jsonField(t, rec, "id")
	recvAddr := jsonField(t, rec, "receivingAddress")

	// rename the slug; the public link moves with it
	newSlug := "tips-" + randHex(t)
	if rec := req(srv, "PATCH", "/v1/gateways/"+gid, token, "", `{"slug":"`+newSlug+`"}`); rec.Code != http.StatusOK || jsonField(t, rec, "slug") != newSlug {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}
	if rec := req(srv, "GET", "/v1/link/"+newSlug, "", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("new slug should resolve: %d", rec.Code)
	}
	if rec := req(srv, "GET", "/v1/link/"+slug, "", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("old slug should 404: %d", rec.Code)
	}

	// change kind donation -> payment; the wallet's product claim must follow
	if rec := req(srv, "PATCH", "/v1/gateways/"+gid, token, "", `{"kind":"payment"}`); rec.Code != http.StatusOK || jsonField(t, rec, "kind") != "payment" {
		t.Fatalf("change kind: %d %s", rec.Code, rec.Body.String())
	}
	if owner, ok, err := pg.GetWalletOwner(context.Background(), recvAddr); err != nil || !ok || owner.Product != store.ProductPayment {
		t.Fatalf("wallet product should be 'payment' after kind change: %+v ok=%v err=%v", owner, ok, err)
	}

	// a slug already used by another merchant can't be taken
	_, _, token2 := makeMerchant(t, pg)
	taken := "taken-" + randHex(t)
	if rec := req(srv, "POST", "/v1/gateways", token2, "", `{"slug":"`+taken+`","displayName":"Other"}`); rec.Code != http.StatusCreated {
		t.Fatalf("second merchant create: %d %s", rec.Code, rec.Body.String())
	}
	if rec := req(srv, "PATCH", "/v1/gateways/"+gid, token, "", `{"slug":"`+taken+`"}`); rec.Code != http.StatusConflict {
		t.Fatalf("colliding slug should 409: %d %s", rec.Code, rec.Body.String())
	}

	// a different merchant cannot delete this gateway
	if rec := req(srv, "DELETE", "/v1/gateways/"+gid, token2, "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete should 404: %d", rec.Code)
	}

	// delete frees the wallet: the merchant can create a fresh link on it
	if rec := req(srv, "DELETE", "/v1/gateways/"+gid, token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := req(srv, "GET", "/v1/gateways/"+gid, token, "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted gateway should 404: %d", rec.Code)
	}
	if owner, ok, _ := pg.GetWalletOwner(context.Background(), recvAddr); ok {
		t.Fatalf("wallet should be released after delete, still owned by %+v", owner)
	}
	if rec := req(srv, "POST", "/v1/gateways", token, "", `{"kind":"payment","slug":"again-`+randHex(t)+`","displayName":"Reborn"}`); rec.Code != http.StatusCreated {
		t.Fatalf("recreate on freed wallet: %d %s", rec.Code, rec.Body.String())
	}
}

// TestWebhookDelete: a merchant can remove one webhook endpoint from a gateway it owns.
func TestWebhookDelete(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, _, token := makeMerchant(t, pg)
	gid := jsonField(t, req(srv, "POST", "/v1/gateways", token, "", `{"slug":"wh-`+randHex(t)+`","displayName":"x"}`), "id")

	rec := req(srv, "POST", "/v1/gateways/"+gid+"/webhooks", token, "", `{"url":"https://example.com/hook"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", rec.Code, rec.Body.String())
	}
	whid := jsonField(t, rec, "id")
	if rec := req(srv, "DELETE", "/v1/gateways/"+gid+"/webhooks/"+whid, token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete webhook: %d %s", rec.Code, rec.Body.String())
	}
	rec = req(srv, "GET", "/v1/gateways/"+gid+"/webhooks", token, "", "")
	var m struct {
		Webhooks []any `json:"webhooks"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	if len(m.Webhooks) != 0 {
		t.Fatalf("webhooks should be empty after delete, got %d (body=%s)", len(m.Webhooks), rec.Body.String())
	}
}

// TestGatewayRejectsUnprovenReceivingAddress: the receiving wallet must be the
// ton_proof-proven login wallet. Accepting an arbitrary address from the body let
// anyone squat a wallet they do not control (blocking its real owner) — audit TP-09.
func TestGatewayRejectsUnprovenReceivingAddress(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, wallet, token := makeMerchant(t, pg)

	// A different, valid wallet is rejected.
	var other tonaddr.Address
	other.Hash[0] = 0x44
	if rec := req(srv, "POST", "/v1/gateways", token, "", `{"slug":"squat-`+randHex(t)+`","displayName":"x","receivingAddress":"`+other.String()+`"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("unproven receiving address: code=%d, want 403 (body=%s)", rec.Code, rec.Body.String())
	}

	// The same wallet in its bounceable (EQ) form is the same account and is accepted.
	a, err := tonaddr.Parse(wallet)
	if err != nil {
		t.Fatal(err)
	}
	if rec := req(srv, "POST", "/v1/gateways", token, "", `{"slug":"own-`+randHex(t)+`","displayName":"x","receivingAddress":"`+a.Friendly(true)+`"}`); rec.Code != http.StatusCreated {
		t.Fatalf("same wallet (EQ form): code=%d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
}

// TestCheckoutHidesInvoiceMetadata: the public checkout is keyed by the invoice id
// and must not expose the merchant's opaque metadata (order ids, references).
func TestCheckoutHidesInvoiceMetadata(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, _, token := makeMerchant(t, pg)
	slug := "meta-" + randHex(t)
	if rec := req(srv, "POST", "/v1/gateways", token, "", `{"kind":"donation","slug":"`+slug+`","displayName":"Tips"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create donation link: %d %s", rec.Code, rec.Body.String())
	}
	rec := req(srv, "POST", "/v1/donate/"+slug, "", "", `{"amountNano":500000000,"metadata":{"orderId":"SECRET-REF"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("donate: %d %s", rec.Code, rec.Body.String())
	}
	id := jsonField(t, rec, "id")
	rec = req(srv, "GET", "/v1/checkout/"+id, "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("checkout: %d %s", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); strings.Contains(body, "SECRET-REF") || strings.Contains(body, `"metadata"`) {
		t.Fatalf("public checkout leaked invoice metadata: %s", body)
	}
}

// TestSuspendedMerchantLosesControlPlane: a stateless session token must not keep
// working after the merchant is suspended.
func TestSuspendedMerchantLosesControlPlane(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	id, _, token := makeMerchant(t, pg)
	if rec := req(srv, "GET", "/v1/me", token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("active merchant /me: %d", rec.Code)
	}
	if err := pg.SetMerchantStatus(context.Background(), id, store.MerchantSuspended); err != nil {
		t.Fatal(err)
	}
	if rec := req(srv, "GET", "/v1/me", token, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("suspended merchant /me: code=%d, want 401", rec.Code)
	}
}

// TestLogoutInvalidatesSessions: bumping the session version must invalidate every
// token issued before, without waiting for the 24h expiry.
func TestLogoutInvalidatesSessions(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, _, token := makeMerchant(t, pg)
	if rec := req(srv, "GET", "/v1/me", token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("before logout /me: %d", rec.Code)
	}
	if rec := req(srv, "POST", "/v1/logout", token, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("logout: %d %s", rec.Code, rec.Body.String())
	}
	if rec := req(srv, "GET", "/v1/me", token, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token must be dead after logout, got %d", rec.Code)
	}
}

// TestReservedAndTombstonedSlugs: app routes and released slugs are not claimable.
func TestReservedAndTombstonedSlugs(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, _, tokenA := makeMerchant(t, pg)
	_, _, tokenB := makeMerchant(t, pg)

	// Reserved app/brand names are rejected.
	for _, bad := range []string{"dashboard", "pay", "api", "healthz", "tonpayment"} {
		if rec := req(srv, "POST", "/v1/gateways", tokenB, "", `{"slug":"`+bad+`","displayName":"x"}`); rec.Code != http.StatusConflict {
			t.Fatalf("reserved slug %q: code=%d, want 409 (body=%s)", bad, rec.Code, rec.Body.String())
		}
	}
	// Invalid characters and lengths are a 400, not a silent rename.
	for _, bad := range []string{"ab", "caf\u00e9", "a/b"} {
		if rec := req(srv, "POST", "/v1/gateways", tokenB, "", `{"slug":"`+bad+`","displayName":"x"}`); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid slug %q: code=%d, want 400", bad, rec.Code)
		}
	}

	s1 := "tomb-" + randHex(t)
	s2 := "moved-" + randHex(t)
	gid := jsonField(t, req(srv, "POST", "/v1/gateways", tokenA, "", `{"slug":"`+s1+`","displayName":"A"}`), "id")
	if gid == "" {
		t.Fatal("create A")
	}
	if rec := req(srv, "PATCH", "/v1/gateways/"+gid, tokenA, "", `{"slug":"`+s2+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}
	// The old slug is tombstoned, the new one is taken.
	if rec := req(srv, "POST", "/v1/gateways", tokenB, "", `{"slug":"`+s1+`","displayName":"B"}`); rec.Code != http.StatusConflict {
		t.Fatalf("old slug after rename: code=%d, want 409", rec.Code)
	}
	// Deleting the link tombstones the current slug too.
	if rec := req(srv, "DELETE", "/v1/gateways/"+gid, tokenA, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := req(srv, "POST", "/v1/gateways", tokenB, "", `{"slug":"`+s2+`","displayName":"B"}`); rec.Code != http.StatusConflict {
		t.Fatalf("deleted slug: code=%d, want 409 (body=%s)", rec.Code, rec.Body.String())
	}
	// A fresh slug works.
	if rec := req(srv, "POST", "/v1/gateways", tokenB, "", `{"slug":"fresh-`+randHex(t)+`","displayName":"B"}`); rec.Code != http.StatusCreated {
		t.Fatalf("fresh slug: %d %s", rec.Code, rec.Body.String())
	}
}

// TestPlatformFeeIsServerComputedAndEncryptedWebhookSecret covers the fee snapshot on
// invoices and encryption-at-rest for webhook signing secrets.
func TestPlatformFeeAndWebhookSecretAtRest(t *testing.T) {
	var feeWallet tonaddr.Address
	feeWallet.Hash[0] = 0x71
	srv, pg := newMTServerFee(t, 150, feeWallet.String())
	defer pg.Close()
	_, _, token := makeMerchant(t, pg)
	slug := "fee-" + randHex(t)
	if rec := req(srv, "POST", "/v1/gateways", token, "", `{"kind":"donation","slug":"`+slug+`","displayName":"Fee"}`); rec.Code != http.StatusCreated {
		t.Fatalf("gateway: %d %s", rec.Code, rec.Body.String())
	}
	rec := req(srv, "POST", "/v1/donate/"+slug, "", "", `{"amountNano":2000000000}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("donate: %d %s", rec.Code, rec.Body.String())
	}
	invID := jsonField(t, rec, "id")
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if got, _ := body["feeNano"].(float64); int64(got) != 30_000_000 { // 1.5% of 2 TON
		t.Fatalf("invoice feeNano = %v, want 30000000 (body=%s)", body["feeNano"], rec.Body.String())
	}
	// Public checkout returns the same server-computed fee.
	rec = req(srv, "GET", "/v1/checkout/"+invID, "", "", "")
	var co struct {
		Fee map[string]any `json:"fee"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &co); err != nil {
		t.Fatal(err)
	}
	if got, _ := co.Fee["feeNano"].(float64); int64(got) != 30_000_000 {
		t.Fatalf("checkout feeNano = %v, want 30000000", co.Fee["feeNano"])
	}

	// Webhook secret: returned once in plaintext, stored encrypted.
	_, _, tokenHook := makeMerchant(t, pg)
	gid := jsonField(t, req(srv, "POST", "/v1/gateways", tokenHook, "", `{"kind":"payment","slug":"hooks-`+randHex(t)+`","displayName":"H"}`), "id")
	rec = req(srv, "POST", "/v1/gateways/"+gid+"/webhooks", tokenHook, "", `{"url":"https://example.com/hook"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", rec.Code, rec.Body.String())
	}
	plain := jsonField(t, rec, "secret")
	if len(plain) < 10 {
		t.Fatalf("webhook secret not returned once: %q", plain)
	}
	stored := rawWebhookSecret(t)
	if stored == plain || len(stored) < 4 || stored[:3] != "v1:" {
		t.Fatalf("webhook secret not encrypted at rest: stored=%q", stored)
	}
	// The list endpoint never returns the secret.
	rec = req(srv, "GET", "/v1/gateways/"+gid+"/webhooks", tokenHook, "", "")
	if strings.Contains(rec.Body.String(), plain) {
		t.Fatalf("webhook list leaked the secret: %s", rec.Body.String())
	}
}

// rawWebhookSecret reads the stored column directly, to prove encryption at rest.
func rawWebhookSecret(t *testing.T) string {
	t.Helper()
	url := os.Getenv("TON_TEST_DATABASE_URL")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var secret string
	if err := pool.QueryRow(ctx, `SELECT secret FROM webhook_endpoints ORDER BY created_at DESC LIMIT 1`).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	return secret
}

// TestAssetUploadAndDelete: one of the merchant's uploaded images can be removed,
// which is what frees a slot under the 20-image cap.
func TestAssetUploadAndDelete(t *testing.T) {
	srv, pg := newMTServer(t)
	defer pg.Close()
	_, _, token := makeMerchant(t, pg)
	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	newReq := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, path, bytes.NewReader(png))
		r.Header.Set("Content-Type", "image/png")
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, newReq("POST", "/v1/assets"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	var up struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &up)
	if !strings.HasPrefix(up.URL, "/v1/asset/") {
		t.Fatalf("upload url: %q", up.URL)
	}
	id := strings.TrimPrefix(up.URL, "/v1/asset/")
	del := httptest.NewRequest("DELETE", "/v1/assets/"+id, nil)
	del.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, del)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	// The image is gone from the public endpoint too.
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/asset/"+id, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("asset after delete: %d, want 404", rec.Code)
	}
}
