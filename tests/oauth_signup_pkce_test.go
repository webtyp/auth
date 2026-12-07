//go:build !wasm

package tests

import (
	"strings"
	"testing"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
	"webtyp.com/auth/oauth2"
	"webtyp.com/ddl"
	"webtyp.com/orm"
	"webtyp.com/router/backend/mock"
	"webtyp.com/sqlite"
)

// oauthFlow mounts an authority with one mock provider (built with opts) and runs /oauth/<p> then
// its callback, carrying the cookies withPKCE says; it returns the module and the callback context.
func oauthFlow(t *testing.T, info auth.OAuthUserInfo, withPKCE bool, opts ...oauth2.Option) (*authority.Module, *mock.Context) {
	t.Helper()
	conn, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	db := orm.New(conn)
	if err := authority.Migrate(db.RawConn(), db.RawConn().(ddl.Compiler)); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if err != nil {
		t.Fatalf("authority.New: %v", err)
	}
	p := &MockProvider{NameVal: "prov", ExchangeCodeVal: auth.OAuthToken{AccessToken: "tok"}, UserInfoVal: info}
	m.Enable(oauth2.New(m, m, m, m.Ports().Report, []auth.OAuthProvider{p}, opts...))
	r := &mock.Router{}
	m.MountAPI(r)

	begin := &mock.Context{InMethod: "GET", InPath: "/oauth/prov"}
	r.Invoke("GET", "/oauth/prov", begin)
	state := strings.TrimPrefix(begin.GetHeader("Location"), "http://mock/")
	cb := &mock.Context{InMethod: "GET", InPath: "/oauth/callback/prov?state=" + state + "&code=c"}
	if c, ok := begin.Cookie("oauth_nonce"); ok {
		cb.SetCookie(c)
	}
	if c, ok := begin.Cookie("oauth_pkce"); ok && withPKCE {
		cb.SetCookie(c)
	}
	r.Invoke("GET", "/oauth/callback/prov", cb)
	return m, cb
}

var newcomer = auth.OAuthUserInfo{ID: "g-1", Email: "new@example.com", Name: "New", EmailVerified: true}

func TestOAuthSignUp_OffByDefaultRejectsUnknownAccount(t *testing.T) {
	m, cb := oauthFlow(t, newcomer, true)
	if cb.Status != 401 {
		t.Fatalf("a provider account nobody in the app has must get 401 without WithSignUp, got %d", cb.Status)
	}
	if _, err := m.UserByEmail("new@example.com"); err == nil {
		t.Fatal("no user may be created without WithSignUp")
	}
}

func TestOAuthSignUp_WithSignUpCreatesTheUser(t *testing.T) {
	m, cb := oauthFlow(t, newcomer, true, oauth2.WithSignUp())
	if cb.Status != 302 {
		t.Fatalf("WithSignUp lets a new account in: want 302, got %d", cb.Status)
	}
	if _, err := m.UserByEmail("new@example.com"); err != nil {
		t.Fatalf("WithSignUp must create the user: %v", err)
	}
}

func TestOAuthPKCE_CallbackWithoutVerifierFails(t *testing.T) {
	_, cb := oauthFlow(t, newcomer, false, oauth2.WithSignUp())
	if cb.Status != 401 {
		t.Fatalf("a callback without the PKCE verifier cookie must get 401, got %d", cb.Status)
	}
}

func TestOAuthPKCE_AuthCodeURLCarriesS256Challenge(t *testing.T) {
	u := oauth2.AuthCodeURL(auth.OAuthConfig{AuthURL: "https://p/auth", ClientID: "id", RedirectURL: "https://a/cb"}, "st", "ch-1")
	for _, want := range []string{"code_challenge=ch-1", "code_challenge_method=S256", "state=st"} {
		if !strings.Contains(u, want) {
			t.Errorf("AuthCodeURL %q lacks %q", u, want)
		}
	}
}
