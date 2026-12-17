package tests

import (
	"testing"
	"time"

	passkeyentry "webtyp.com/auth/passkey/entry"
	trustedipentry "webtyp.com/auth/trusted_ip/entry"
	"webtyp.com/view"
)

// The entry screens are named by config/browser.go, which the server also compiles.
var (
	_ view.EntryScreen = passkeyentry.Screen
	_ view.EntryScreen = trustedipentry.Screen
)

// Without a device that runs passkeys the second factor fails with a clear error, before calling the server.
func TestSecondFactorWithoutPasskeysFails(t *testing.T) {
	got := make(chan error, 1)
	passkeyentry.SecondFactor(view.BrowserDeps{}).Verify(func(err error) { got <- err })
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("Verify without BrowserDeps.Device returned nil, want an error naming Browser.Device")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Verify without BrowserDeps.Device never answered")
	}
}
