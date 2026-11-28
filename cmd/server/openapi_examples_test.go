package main

import (
	"os"
	"regexp"
	"testing"

	"github.com/aturzone/TONpayment/internal/tonaddr"
)

// TestOpenAPIExampleAddressesParse keeps the published API examples usable: a
// client copying an address from api/openapi.yaml must not get a checksum error.
func TestOpenAPIExampleAddressesParse(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	re := regexp.MustCompile(`[EU]Q[A-Za-z0-9_-]{46}`)
	found := re.FindAllString(string(b), -1)
	if len(found) == 0 {
		t.Fatal("no example TON addresses found in the OpenAPI spec")
	}
	for _, a := range found {
		if _, err := tonaddr.Parse(a); err != nil {
			t.Errorf("OpenAPI example address %q does not parse: %v", a, err)
		}
	}
}
