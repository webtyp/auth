package entry

import (
	"strings"
	"testing"

	"webtyp.com/unixid"
	"webtyp.com/view"
)

func TestSetupEntry_LabelAndHelp(t *testing.T) {
	id, err := unixid.NewUnixID()
	if err != nil {
		t.Fatal(err)
	}
	e, err := setupEntry(view.BrowserDeps{IDs: id})
	if err != nil {
		t.Fatalf("setupEntry: %v", err)
	}
	html := e.Form.String()
	if !strings.Contains(html, "Setup code") {
		t.Errorf("setupEntry form missing label %q:\n%s", "Setup code", html)
	}
	if !strings.Contains(html, "Printed in the server log") {
		t.Errorf("setupEntry form missing help %q:\n%s", "Printed in the server log", html)
	}
	if strings.Contains(html, ">Key<") {
		t.Errorf("setupEntry form still uses label Key:\n%s", html)
	}
}

func TestSetupErrorText_DistinguishesCodeAndPasskey(t *testing.T) {
	if got := setupErrorText(serverStatusError(400)); got != textSetupFailed {
		t.Errorf("400 -> %q, want %q", got, textSetupFailed)
	}
	if got := setupErrorText(serverStatusError(403)); got != textSetupFailed {
		t.Errorf("403 -> %q, want %q", got, textSetupFailed)
	}
	if err := createPasskey(nil, "/opts", nil, "/finish", "", ""); setupErrorText(err) != textSetupPasskeyFailed {
		t.Errorf("nil passkeys (%v) -> %q, want %q", err, setupErrorText(err), textSetupPasskeyFailed)
	}
	if got := setupErrorText(passkeyCeremonyError{cause: errNoPasskeys}); got != textSetupPasskeyFailed {
		t.Errorf("ceremony error -> %q, want %q", got, textSetupPasskeyFailed)
	}
}
