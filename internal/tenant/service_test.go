package tenant

import (
	"errors"
	"strings"
	"testing"

	"github.com/aturzone/TONpayment/internal/store"
)

func TestValidateSlug(t *testing.T) {
	valid := []string{"shop", "my-shop", "shop_2", "a1b2c3", strings.Repeat("a", 40)}
	for _, s := range valid {
		if err := ValidateSlug(s); err != nil {
			t.Errorf("ValidateSlug(%q) = %v, want nil", s, err)
		}
	}
	for _, s := range []string{"", "ab", strings.Repeat("a", 41), "café", "a/b", "a.b", "a b", "SHOP"} {
		if err := ValidateSlug(s); err == nil {
			t.Errorf("ValidateSlug(%q) should fail", s)
		}
	}
	for _, s := range []string{"dashboard", "pay", "api", "_next", "healthz", "tonpayment", "blog", "admin"} {
		if err := ValidateSlug(s); !errors.Is(err, ErrSlugReserved) {
			t.Errorf("ValidateSlug(%q) = %v, want ErrSlugReserved", s, err)
		}
	}
}

func TestValidateSlugLengthError(t *testing.T) {
	if err := ValidateSlug("ab"); !errors.Is(err, store.ErrSlugInvalid) {
		t.Fatalf("short slug: got %v, want ErrSlugInvalid", err)
	}
}

func TestNormalizeSlug(t *testing.T) {
	cases := map[string]string{
		" My Shop ": "my-shop",
		"MY-SHOP":   "my-shop",
		"café":      "café", // rejected by ValidateSlug, never silently mangled
	}
	for in, want := range cases {
		if got := NormalizeSlug(in); got != want {
			t.Errorf("NormalizeSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateGatewayFields(t *testing.T) {
	if err := validateGatewayFields("Fine", map[string]any{"primary": "#0098ea"}, nil); err != nil {
		t.Fatalf("normal fields rejected: %v", err)
	}
	if err := validateGatewayFields(strings.Repeat("x", 81), nil, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("long display name: got %v, want ErrInvalidInput", err)
	}
	big := map[string]any{"blob": strings.Repeat("a", 9000)}
	if err := validateGatewayFields("ok", big, nil); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized branding: got %v, want ErrInvalidInput", err)
	}
}
