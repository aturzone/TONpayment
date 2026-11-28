package telegrambot

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type redactTransport struct{}

func (redactTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// net/http turns a transport failure into *url.Error carrying the full URL,
	// including the bot token. Simulate exactly that.
	return nil, &url.Error{Op: r.Method, URL: r.URL.String(), Err: errors.New("dial tcp: timeout")}
}

// TestBotTokenNeverLeaksInErrors: the token lives in the Bot API URL, so a raw
// transport error would log it. Every error returned by call() must be scrubbed.
func TestBotTokenNeverLeaksInErrors(t *testing.T) {
	const secret = "123456:SUPER-SECRET-TOKEN"
	c := &client{token: secret, http: &http.Client{Transport: redactTransport{}}}
	err := c.call(context.Background(), "sendMessage", map[string]any{"chat_id": 1, "text": "x"}, nil)
	if err == nil {
		t.Fatal("expected a transport error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the bot token: %v", err)
	}
	if !strings.Contains(err.Error(), "<redacted>") {
		t.Fatalf("expected a redacted marker, got: %v", err)
	}
}
