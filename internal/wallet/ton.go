package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aturzone/TONpayment/internal/store"
	"github.com/aturzone/TONpayment/internal/tonaddr"
)

// TonVerifier confirms a payment by reading the receiving address's incoming
// transactions from the toncenter v2 API and matching by comment (memo) and
// amount. It fails closed: any error returns (false, "", err) so the invoice
// simply stays pending.
//
// It also implements BatchVerifier: many invoices that share a receiving address
// (a merchant's own wallet hosts all of its invoices) are resolved with a single
// upstream read, and every read is paced by a shared rate limiter — together these
// keep the poller from bursting past toncenter's per-second limit under a backlog.
type TonVerifier struct {
	apiBase string
	apiKey  string
	http    *http.Client
	limiter *evenLimiter
}

var (
	_ Verifier      = (*TonVerifier)(nil)
	_ BatchVerifier = (*TonVerifier)(nil)
)

// NewTonVerifier builds a verifier against the toncenter v2 API. A nil client
// gets a sane default with a request timeout; pass your own to tune transport or
// reuse connections. Rate pacing is OFF by default (the library makes no
// assumptions); the server enables it with SetRateLimit from configuration.
func NewTonVerifier(apiBase, apiKey string, client *http.Client) *TonVerifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &TonVerifier{apiBase: apiBase, apiKey: apiKey, http: client, limiter: newEvenLimiter(0)}
}

// SetRateLimit caps upstream reads to rps requests/second (even-paced, no burst),
// shared across every call this verifier makes. 0 disables pacing.
func (v *TonVerifier) SetRateLimit(rps float64) { v.limiter = newEvenLimiter(rps) }

type tcTx struct {
	Utime         int64 `json:"utime"`
	TransactionID struct {
		Lt   string `json:"lt"`
		Hash string `json:"hash"`
	} `json:"transaction_id"`
	InMsg struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
		Value       string `json:"value"` // nanoTON, as a string
		Message     string `json:"message"`
		Bounced     bool   `json:"bounced"` // this message is itself a bounce
	} `json:"in_msg"`
	// OutMsgs lets us detect the other failure mode: the receiving account accepted
	// the message and then bounced the funds back (an uninitialized/wrong contract).
	// in_msg.value still shows the amount in that case, so without this a returned
	// transfer would be credited as paid.
	OutMsgs []struct {
		Bounced     bool   `json:"bounced"`
		Value       string `json:"value"`
		Destination string `json:"destination"`
		Message     string `json:"message"`
	} `json:"out_msgs"`
}

type tcResponse struct {
	OK     bool   `json:"ok"`
	Result []tcTx `json:"result"`
}

// Page bounds: up to 5 pages of 100 transactions per address per check. Pagination
// stops as soon as a page reaches back past `since` (the oldest invoice creation),
// so a busy address does not silently lose a payment beyond the first window and a
// quiet one still costs a single request.
const (
	txPageSize = 100
	maxTxPages = 5
)

// fetchTransactions reads payTo's incoming transactions, newest first, paging back
// until it passes `since` (unix seconds; 0 = one page). Each page waits for a slot
// in the shared rate budget. ctx bounds both the wait and every request.
func (v *TonVerifier) fetchTransactions(ctx context.Context, payTo string, since int64) ([]tcTx, error) {
	if payTo == "" {
		return nil, errors.New("invoice has no receiving address")
	}
	var all []tcTx
	lt := ""
	for page := 0; page < maxTxPages; page++ {
		if err := v.limiter.wait(ctx); err != nil {
			return all, err
		}
		q := url.Values{}
		q.Set("address", payTo)
		q.Set("limit", strconv.Itoa(txPageSize))
		q.Set("archival", "true")
		if lt != "" {
			q.Set("lt", lt)
		}
		u := strings.TrimRight(v.apiBase, "/") + "/getTransactions?" + q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return all, err
		}
		// Header, not query: a key in the URL ends up in proxy/access logs.
		if v.apiKey != "" {
			req.Header.Set("X-API-Key", v.apiKey)
		}
		resp, err := v.http.Do(req)
		if err != nil {
			return all, err
		}
		var body tcResponse
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			// 429 included: fail closed, the invoice(s) stay pending and retry next tick.
			return all, fmt.Errorf("toncenter status %d", resp.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&body)
		resp.Body.Close()
		if err != nil {
			return all, err
		}
		all = append(all, body.Result...)
		if len(body.Result) < txPageSize {
			break
		}
		last := body.Result[len(body.Result)-1]
		if last.TransactionID.Lt == "" {
			break
		}
		lt = last.TransactionID.Lt
		if since > 0 && last.Utime > 0 && last.Utime < since {
			break
		}
	}
	return all, nil
}

// matchInvoice reports whether any tx in txs satisfies inv. It is a pure function
// over an already-fetched transaction list, so the single-invoice and batched
// per-address paths apply identical matching.
//
// A transaction returned by getTransactions(archival) is already in a committed
// masterchain block — TON has deterministic finality, so there is no probabilistic
// "0-conf" reorg to wait out. The comment is public and unauthenticated, so we
// require the exact memo AND a sufficient amount to the receiving address (the
// query target) — that triple is the real protection. The address leg is enforced
// by toncenter scoping results to the queried address (every in_msg here is a
// message TO inv.PayTo); the memo+amount match then binds the payment to THIS
// invoice. See SECURITY.md.
// bouncedBack reports whether the transaction returned the incoming transfer to the
// payer. toncenter v2 does not expose the message bounce flag, so this recognises
// the bounce shape instead: an out message of the same transaction that goes back
// to the payer, carries no comment, and returns essentially the whole value (a
// bounce refunds the message value minus small forwarding fees). Without this, a
// transfer to an account that rejects/returns it would still look paid because
// in_msg.value shows the amount.
func bouncedBack(tx tcTx) bool {
	if tx.InMsg.Bounced {
		return true
	}
	inVal, err := strconv.ParseInt(tx.InMsg.Value, 10, 64)
	if err != nil || inVal <= 0 || tx.InMsg.Source == "" {
		return false
	}
	pyer, err := tonaddr.Parse(tx.InMsg.Source)
	if err != nil {
		return false
	}
	for _, om := range tx.OutMsgs {
		if om.Bounced {
			if n, err := strconv.ParseInt(om.Value, 10, 64); err == nil && n > 0 {
				return true
			}
		}
		if om.Message != "" || om.Destination == "" {
			continue
		}
		dst, err := tonaddr.Parse(om.Destination)
		if err != nil || dst.Raw() != pyer.Raw() {
			continue
		}
		outVal, err := strconv.ParseInt(om.Value, 10, 64)
		if err != nil {
			continue
		}
		// Fees are a fraction of a percent; 90% is comfortably below a refund and far
		// above any legitimate forwarding a merchant wallet does in the same tx.
		if float64(outVal) >= 0.9*float64(inVal) {
			return true
		}
	}
	return false
}

func matchInvoice(inv store.Invoice, txs []tcTx) (bool, string) {
	// inv.PayTo is canonical, but toncenter may return the destination in a different
	// representation of the same account, so compare by account identity, not string.
	want, wantErr := tonaddr.Parse(inv.PayTo)
	for _, tx := range txs {
		// A bounced message is a refund: never credit it.
		if tx.InMsg.Bounced {
			continue
		}
		if bouncedBack(tx) {
			continue
		}
		if tx.InMsg.Message != inv.Memo {
			continue
		}
		// Defense in depth: ignore a transaction that predates the invoice — a memo can
		// only legitimately appear in a payment made after the invoice was created. The
		// generous skew avoids rejecting a real payment over minor clock differences.
		if tx.Utime > 0 && !inv.CreatedAt.IsZero() && tx.Utime < inv.CreatedAt.Add(-time.Hour).Unix() {
			continue
		}
		// Defense in depth: the query is already scoped to inv.PayTo, but verify the
		// destination ourselves too. Fail closed: a present destination must parse
		// AND match our account — a different account OR an unparseable one is not
		// credited. (An absent destination falls back to toncenter's query scope.)
		if wantErr == nil && tx.InMsg.Destination != "" {
			got, err := tonaddr.Parse(tx.InMsg.Destination)
			if err != nil || got.Raw() != want.Raw() {
				continue
			}
		}
		val, err := strconv.ParseInt(tx.InMsg.Value, 10, 64)
		if err != nil {
			continue
		}
		if val >= inv.AmountNano {
			return true, tx.TransactionID.Hash
		}
	}
	return false, ""
}

// Verify confirms a single invoice (the on-demand GET /status path). It bounds the
// whole operation — including any wait for a rate-limit slot — so a status check
// can never hang indefinitely; a timeout simply leaves the invoice pending.
func (v *TonVerifier) Verify(inv store.Invoice) (bool, string, error) {
	if inv.PayTo == "" {
		return false, "", errors.New("invoice has no receiving address")
	}
	if inv.Memo == "" {
		// Defensive: an empty memo would match any plain (no-comment) transfer.
		// NewMemo always produces a non-empty memo, so this only catches corruption.
		return false, "", errors.New("invoice has no memo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	since := int64(0)
	if !inv.CreatedAt.IsZero() {
		since = inv.CreatedAt.Add(-time.Hour).Unix()
	}
	txs, err := v.fetchTransactions(ctx, inv.PayTo, since)
	if err != nil {
		return false, "", err
	}
	paid, hash := matchInvoice(inv, txs)
	return paid, hash, nil
}

// VerifyFee confirms the platform-fee leg of an invoice: a transfer of at least
// FeeNano to FeeWallet carrying the invoice's memo. It is only called when a fee
// snapshot exists, so the extra upstream read happens once per settled fee invoice.
func (v *TonVerifier) VerifyFee(inv store.Invoice) (bool, string, error) {
	if inv.FeeNano <= 0 || inv.FeeWallet == "" {
		return true, "", nil
	}
	since := int64(0)
	if !inv.CreatedAt.IsZero() {
		since = inv.CreatedAt.Add(-time.Hour).Unix()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	txs, err := v.fetchTransactions(ctx, inv.FeeWallet, since)
	if err != nil {
		return false, "", err
	}
	fee := store.Invoice{PayTo: inv.FeeWallet, Memo: inv.Memo, AmountNano: inv.FeeNano, CreatedAt: inv.CreatedAt}
	paid, hash := matchInvoice(fee, txs)
	return paid, hash, nil
}

// VerifyAddress resolves every invoice that shares payTo with a single upstream
// read — the poller's batched hot path. One transaction list is matched against
// all invoices in memory, so N invoices on one merchant wallet cost ONE toncenter
// request instead of N. A read error is reported per-invoice (fail closed), so the
// whole batch simply stays pending and retries next tick.
func (v *TonVerifier) VerifyAddress(ctx context.Context, payTo string, invs []store.Invoice) []AddrResult {
	out := make([]AddrResult, len(invs))
	for i := range invs {
		out[i].Invoice = invs[i]
	}
	var since int64
	for i := range invs {
		if !invs[i].CreatedAt.IsZero() {
			t := invs[i].CreatedAt.Add(-time.Hour).Unix()
			if since == 0 || t < since {
				since = t
			}
		}
	}
	txs, err := v.fetchTransactions(ctx, payTo, since)
	if err != nil {
		for i := range out {
			out[i].Err = err
		}
		return out
	}
	for i := range invs {
		if invs[i].Memo == "" {
			out[i].Err = errors.New("invoice has no memo")
			continue
		}
		out[i].Paid, out[i].TxHash = matchInvoice(invs[i], txs)
	}
	return out
}
