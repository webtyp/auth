//go:build !wasm

package tests

import (
	"testing"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
	"webtyp.com/auth/oauth2"
	"webtyp.com/auth/oauth2/provider/google"
	"webtyp.com/router/backend/mock"
)

func TestOAuthRoutesMatchExportedPaths(t *testing.T) {
	db := newTestDB(t)
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if err != nil {
		t.Fatal(err)
	}

	gProv := &google.GoogleProvider{}
	m.Enable(oauth2.New(m, m, m, m.Ports().Report, []auth.OAuthProvider{gProv}))

	r := &mock.Router{}
	m.MountAPI(r)

	want := map[string]bool{
		auth.PathOAuthStart(google.ProviderName):    false,
		auth.PathOAuthCallback(google.ProviderName): false,
	}
	for _, info := range r.Routes() {
		if _, ok := want[info.Path]; ok {
			want[info.Path] = true
			if !info.IsPublic() {
				t.Errorf("ruta OAuth %s %s debe ser .Public()", info.Method, info.Path)
			}
		}
	}
	for path, found := range want {
		if !found {
			t.Errorf("la ruta exportada %q no fue registrada por Mount", path)
		}
	}

	if got := auth.PathOAuthStart("google"); got != "/oauth/google" {
		t.Errorf("PathOAuthStart cambio: %q", got)
	}
	if got := auth.PathOAuthCallback("google"); got != "/oauth/callback/google" {
		t.Errorf("PathOAuthCallback cambio: %q", got)
	}
}
