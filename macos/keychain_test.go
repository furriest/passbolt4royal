package main

import (
	"os"
	"strings"
	"testing"

	"github.com/keybase/go-keychain"
)

// Пишет во временную запись настоящей Связки ключей, поэтому включается явно.
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("TEST_KEYCHAIN") == "" {
		t.Skip("задайте TEST_KEYCHAIN=1")
	}
	const acc = "passbolt4royal-test"
	defer keychain.DeleteItem(keychainItem(acc))
	for _, v := range []string{"первый", strings.Repeat("k", 9000)} {
		if err := saveKey(acc, v); err != nil {
			t.Fatal(err)
		}
		if got, err := loadKey(acc); err != nil || got != v {
			t.Fatalf("len=%d %v", len(got), err)
		}
	}
}
