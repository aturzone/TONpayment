package service

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aturzone/TONpayment/internal/store"
	"github.com/aturzone/TONpayment/internal/tonaddr"
)

type fakeVerifier struct{ paid bool }

func (f fakeVerifier) Verify(_ store.Invoice) (bool, string, error) { return f.paid, "tx-1", nil }

// conflictOnceStore reports a memo collision on the first CreateInvoice call, then
// delegates — exercising the service's regenerate-and-retry path.
type conflictOnceStore struct {
	store.Store
	calls int
}

func (c *conflictOnceStore) CreateInvoice(inv store.Invoice) error {
	c.calls++
	if c.calls == 1 {
		return store.ErrMemoExists
	}
	return c.Store.CreateInvoice(inv)
}

// countingWebhook records how many times an invoice settlement notified us.
type countingWebhook struct{ n int32 }

func (c *countingWebhook) Fire(_ store.Invoice) { atomic.AddInt32(&c.n, 1) }

func newMem(t *testing.T) store.Store {
	t.Helper()
	st, err := store.NewMemory("")
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestCreateThenCheckStatusPaid(t *testing.T) {
	svc := New(newMem(t), fakeVerifier{paid: true}, "UQpay", time.Hour, nil)
	inv, err := svc.CreateInvoice("", 2_500_000_000, time.Hour, map[string]string{"orderId": "o1"})
	if err != nil {
		t.Fatal(err)
	}
	if inv.Status != store.StatusPending || inv.Memo == "" || inv.PayTo != "UQpay" || inv.Currency != "TON" {
		t.Fatalf("bad new invoice: %+v", inv)
	}
	got, err := svc.CheckStatus(inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusPaid || got.TxHash != "tx-1" || got.PaidAt.IsZero() {
		t.Fatalf("after payment: %+v", got)
	}
}

func TestCreateInvoiceRetriesOnMemoConflict(t *testing.T) {
	cs := &conflictOnceStore{Store: newMem(t)}
	svc := New(cs, fakeVerifier{}, "UQpay", time.Hour, nil)
	inv, err := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cs.calls != 2 {
		t.Fatalf("expected 2 create attempts (1 conflict + 1 success), got %d", cs.calls)
	}
	if got, ok := svc.Get(inv.ID); !ok || got.Status != store.StatusPending {
		t.Fatalf("invoice not stored after retry: %+v ok=%v", got, ok)
	}
}

func TestCheckStatusStaysPendingWhenUnpaid(t *testing.T) {
	svc := New(newMem(t), fakeVerifier{paid: false}, "UQpay", time.Hour, nil)
	inv, _ := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil)
	got, _ := svc.CheckStatus(inv.ID)
	if got.Status != store.StatusPending {
		t.Fatalf("status = %s, want pending", got.Status)
	}
}

func TestCreateInvoiceValidates(t *testing.T) {
	if _, err := New(newMem(t), fakeVerifier{}, "UQpay", time.Hour, nil).CreateInvoice("", 0, time.Hour, nil); err == nil {
		t.Fatal("expected an error for a non-positive amount")
	}
	if _, err := New(newMem(t), fakeVerifier{}, "", time.Hour, nil).CreateInvoice("", 1, time.Hour, nil); err == nil {
		t.Fatal("expected an error when no receiving address is provided or configured")
	}
}

// TestCreateInvoiceUsesValidatedPerRequestPayTo: with no default configured, a
// valid per-request payTo is accepted, canonicalized, and stamped on the invoice.
func TestCreateInvoiceUsesValidatedPerRequestPayTo(t *testing.T) {
	var a tonaddr.Address
	a.Hash[0] = 0xAB
	addr := a.String() // canonical, checksum-valid
	svc := New(newMem(t), fakeVerifier{}, "", time.Hour, nil)
	inv, err := svc.CreateInvoice(addr, 1_000_000_000, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if inv.PayTo != addr {
		t.Fatalf("payTo = %q, want %q", inv.PayTo, addr)
	}
}

func TestCreateInvoiceRejectsInvalidPayTo(t *testing.T) {
	svc := New(newMem(t), fakeVerifier{}, "", time.Hour, nil)
	if _, err := svc.CreateInvoice("not-a-ton-address", 1_000_000_000, time.Hour, nil); err == nil {
		t.Fatal("an invalid payTo must be rejected")
	}
}

func TestCreateInvoiceEnforcesPendingCap(t *testing.T) {
	svc := New(newMem(t), fakeVerifier{}, "UQpay", time.Hour, nil)
	svc.SetLimits(0, 0, 2) // per-address cap of 2
	for i := 0; i < 2; i++ {
		if _, err := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil); err != nil {
			t.Fatalf("create %d should succeed: %v", i, err)
		}
	}
	if _, err := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil); err == nil {
		t.Fatal("create past the per-address cap must be rejected")
	}
}

func TestSetLimitsCapsTTL(t *testing.T) {
	svc := New(newMem(t), fakeVerifier{}, "UQpay", time.Hour, nil)
	svc.SetLimits(time.Minute, 0, 0) // maxTTL = 1 minute
	inv, err := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := inv.ExpiresAt.Sub(inv.CreatedAt); d > time.Minute+time.Second {
		t.Fatalf("ttl = %s, want capped at ~1m", d)
	}
}

func TestCheckStatusExpiresOverdueUnpaid(t *testing.T) {
	st := newMem(t)
	now := time.Now().UTC()
	inv := store.Invoice{
		ID: "inv_x", PayTo: "UQpay", Memo: "TON-1", AmountNano: 1_000_000_000,
		Currency: "TON", Status: store.StatusPending,
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
	}
	if err := st.CreateInvoice(inv); err != nil {
		t.Fatal(err)
	}
	got, err := New(st, fakeVerifier{paid: false}, "UQpay", time.Hour, nil).CheckStatus("inv_x")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusExpired {
		t.Fatalf("status = %s, want expired", got.Status)
	}
}

func TestPaymentBeatsExpiry(t *testing.T) {
	// An invoice already past its TTL but actually paid must settle, not expire.
	st := newMem(t)
	now := time.Now().UTC()
	inv := store.Invoice{
		ID: "inv_late", PayTo: "UQpay", Memo: "TON-2", AmountNano: 1_000_000_000,
		Currency: "TON", Status: store.StatusPending,
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
	}
	if err := st.CreateInvoice(inv); err != nil {
		t.Fatal(err)
	}
	got, _ := New(st, fakeVerifier{paid: true}, "UQpay", time.Hour, nil).CheckStatus("inv_late")
	if got.Status != store.StatusPaid {
		t.Fatalf("status = %s, want paid", got.Status)
	}
}

// TestSettleClaimsOnce guards the settle path directly: two settlement attempts
// on the same invoice (a concurrent-poll race) must fire the webhook exactly once.
func TestSettleClaimsOnce(t *testing.T) {
	cw := &countingWebhook{}
	svc := New(newMem(t), fakeVerifier{paid: true}, "UQpay", time.Hour, cw)
	inv, _ := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil)
	if _, err := svc.settle(inv, "tx-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.settle(inv, "tx-1"); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&cw.n); n != 1 {
		t.Fatalf("webhook fired %d times, want exactly 1", n)
	}
}

// TestNoDoubleSettleUnderConcurrentCheckStatus is the headline idempotency
// guarantee: many concurrent CheckStatus calls settle the invoice once.
func TestNoDoubleSettleUnderConcurrentCheckStatus(t *testing.T) {
	cw := &countingWebhook{}
	svc := New(newMem(t), fakeVerifier{paid: true}, "UQpay", time.Hour, cw)
	inv, _ := svc.CreateInvoice("", 2_500_000_000, time.Hour, nil)

	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = svc.CheckStatus(inv.ID) }()
	}
	wg.Wait()

	got, ok := svc.Get(inv.ID)
	if !ok || got.Status != store.StatusPaid {
		t.Fatalf("status=%v ok=%v, want paid", got.Status, ok)
	}
	if n := atomic.LoadInt32(&cw.n); n != 1 {
		t.Fatalf("webhook fired %d times under concurrency, want exactly 1", n)
	}
}

// countingVerifier records chain reads so a test can prove an expired invoice is
// not verified after the grace period.
type countingVerifier struct{ calls int32 }

func (c *countingVerifier) Verify(store.Invoice) (bool, string, error) {
	atomic.AddInt32(&c.calls, 1)
	return false, "", nil
}

func TestExpiredBeyondGraceSkipsChainCheck(t *testing.T) {
	st := newMem(t)
	cv := &countingVerifier{}
	svc := New(st, cv, "UQpay", time.Hour, nil)
	svc.SetExpiryGrace(time.Hour)
	now := time.Now().UTC()
	old := store.Invoice{ID: "inv_old", PayTo: "UQpay", Memo: "m-old", AmountNano: 1, Status: store.StatusPending, CreatedAt: now.Add(-3 * time.Hour), ExpiresAt: now.Add(-2 * time.Hour)}
	if err := st.CreateInvoice(old); err != nil {
		t.Fatal(err)
	}
	got, err := svc.CheckStatus(old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusExpired {
		t.Fatalf("past-grace invoice should expire, got %q", got.Status)
	}
	if n := atomic.LoadInt32(&cv.calls); n != 0 {
		t.Fatalf("past-grace invoice must not hit the chain, verifier calls=%d", n)
	}

	// Inside the grace the chain is still checked (a payment may have landed late).
	recent := store.Invoice{ID: "inv_recent", PayTo: "UQpay", Memo: "m-new", AmountNano: 1, Status: store.StatusPending, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-10 * time.Minute)}
	if err := st.CreateInvoice(recent); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CheckStatus(recent.ID); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&cv.calls); n != 1 {
		t.Fatalf("within-grace invoice should be verified once, verifier calls=%d", n)
	}
}

// addrVerifier records which receiving addresses were checked.
type addrVerifier struct {
	mu    sync.Mutex
	calls int
	seen  map[string]int
}

func (v *addrVerifier) Verify(inv store.Invoice) (bool, string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	if v.seen == nil {
		v.seen = map[string]int{}
	}
	v.seen[inv.PayTo]++
	return false, "", nil
}

// TestPollBudgetRotatesAddresses: a tick verifies at most the configured number of
// distinct addresses, and the next tick continues with the ones not yet served.
func TestPollBudgetRotatesAddresses(t *testing.T) {
	st := newMem(t)
	v := &addrVerifier{}
	svc := New(st, v, "", time.Hour, nil)
	svc.SetPollBudget(2)
	now := time.Now().UTC()
	for i := 0; i < 4; i++ {
		inv := store.Invoice{
			ID:         "inv_b" + string(rune('a'+i)),
			PayTo:      "UQaddr" + string(rune('a'+i)),
			Memo:       "memo" + string(rune('a'+i)),
			AmountNano: 1,
			Status:     store.StatusPending,
			CreatedAt:  now,
			ExpiresAt:  now.Add(time.Hour),
		}
		if err := st.CreateInvoice(inv); err != nil {
			t.Fatal(err)
		}
	}
	svc.CheckPending(context.Background(), 4)
	if v.calls != 2 {
		t.Fatalf("first tick verified %d addresses, want 2 (budget)", v.calls)
	}
	svc.CheckPending(context.Background(), 4)
	if v.calls != 4 {
		t.Fatalf("second tick should cover the next two addresses, total calls=%d", v.calls)
	}
	for addr, n := range v.seen {
		if n > 1 {
			t.Fatalf("address %s was verified %d times across two ticks; budget did not rotate", addr, n)
		}
	}
}

// feeVerifier settles the main transfer and answers the fee check independently.
type feeVerifier struct {
	paid bool
	hash string
}

func (f feeVerifier) Verify(store.Invoice) (bool, string, error) { return true, "main-tx", nil }
func (f feeVerifier) VerifyFee(store.Invoice) (bool, string, error) {
	return f.paid, f.hash, nil
}

func TestFeeSnapshotAndVerification(t *testing.T) {
	var pay, fee tonaddr.Address
	pay.Hash[0] = 0x51
	fee.Hash[0] = 0x52
	st := newMem(t)
	svc := New(st, feeVerifier{paid: true, hash: "fee-tx"}, pay.String(), time.Hour, nil)
	svc.SetFee(150, fee.String()) // 1.5%
	if bps, wallet := svc.Fee(); bps != 150 || wallet != fee.String() {
		t.Fatalf("fee config not applied: bps=%d wallet=%q", bps, wallet)
	}
	inv, err := svc.CreateInvoice("", 2_000_000_000, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(30_000_000); inv.FeeNano != want {
		t.Fatalf("feeNano = %d, want %d", inv.FeeNano, want)
	}
	if inv.FeeWallet != fee.String() || inv.FeeStatus != store.FeeRequired {
		t.Fatalf("fee snapshot: wallet=%q status=%q", inv.FeeWallet, inv.FeeStatus)
	}
	got, err := svc.CheckStatus(inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusPaid || got.FeeStatus != store.FeePaid || got.FeeTxHash != "fee-tx" {
		t.Fatalf("settlement fee result: status=%q fee=%q tx=%q", got.Status, got.FeeStatus, got.FeeTxHash)
	}
	if stored, ok := st.GetInvoice(inv.ID); !ok || stored.FeeStatus != store.FeePaid {
		t.Fatalf("fee status not persisted: %+v", stored)
	}
}

func TestFeeUnpaidStillSettlesMerchant(t *testing.T) {
	var pay, fee tonaddr.Address
	pay.Hash[0] = 0x53
	fee.Hash[0] = 0x54
	st := newMem(t)
	svc := New(st, feeVerifier{paid: false}, pay.String(), time.Hour, nil)
	svc.SetFee(100, fee.String())
	inv, err := svc.CreateInvoice("", 1_000_000_000, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.CheckStatus(inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusPaid {
		t.Fatalf("merchant payment must not be blocked by a missing fee; status=%q", got.Status)
	}
	if got.FeeStatus != store.FeeUnpaid {
		t.Fatalf("fee status = %q, want unpaid", got.FeeStatus)
	}
}

func TestFeeDisabledOnInvalidWallet(t *testing.T) {
	svc := New(newMem(t), fakeVerifier{paid: true}, "UQpay", time.Hour, nil)
	svc.SetFee(150, "not-an-address")
	if bps, wallet := svc.Fee(); bps != 0 || wallet != "" {
		t.Fatalf("invalid fee wallet must disable the fee, got bps=%d wallet=%q", bps, wallet)
	}
}
