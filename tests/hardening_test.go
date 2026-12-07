//go:build !wasm

package tests

import (
	"errors"
	"strings"
	"testing"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
	emailpassword "webtyp.com/auth/email_password"
	"webtyp.com/json"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/router/backend"
	"webtyp.com/router/backend/mock"
	"webtyp.com/sqlite"
)

func TestCookieSecurity(t *testing.T) {
	login := func(m *authority.Module, cookieName, email, pass string) backend.Cookie {
		r := &mock.Router{}
		m.MountAPI(r)

		loginData := &auth.LoginData{Email: email, Password: pass}
		var postBody string
		json.Encode(loginData, &postBody)
		ctx := &mock.Context{
			InMethod: "POST",
			InPath:   auth.PathLogin,
			InBody:   []byte(postBody),
		}
		ctx.SetHeader("Content-Type", "application/json")

		r.Invoke("POST", auth.PathLogin, ctx)
		if ctx.Status != 302 {
			t.Fatalf("login failed: status %d, body %s", ctx.Status, string(ctx.ResponseBody()))
		}

		c, ok := ctx.Cookie("__Host-" + cookieName)
		if !ok {
			t.Fatal("no cookie set")
		}
		return c
	}

	t.Run("Cookie Mode Flags", func(t *testing.T) {
		db := newTestDB(t)
		m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}, TokenTTL: 3600, CookieName: "session"})
		if err != nil {
			t.Fatalf("authority.New failed: %v", err)
		}
		m.Enable(emailpassword.New(m, m, m.Ports().Report))
		email, pass := "cookie1@example.com", "password123"
		admin, err := m.CreateUser(email, "Admin", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := emailpassword.SetPassword(m, admin.Id, pass, nil); err != nil {
			t.Fatal(err)
		}

		c := login(m, "session", email, pass)

		if c.Name != "__Host-session" {
			t.Errorf("expected cookie name '__Host-session', got %s", c.Name)
		}
		if !c.HttpOnly {
			t.Errorf("expected HttpOnly=true")
		}
		if !c.Secure {
			t.Errorf("expected Secure=true")
		}
		if c.SameSite != backend.SameSiteStrict {
			t.Errorf("expected SameSite=Strict, got %v", c.SameSite)
		}
		if c.Path != "/" {
			t.Errorf("expected Path=/, got %s", c.Path)
		}
		if c.MaxAge != 3600 {
			t.Errorf("expected MaxAge=3600, got %d", c.MaxAge)
		}
	})

	t.Run("Custom Cookie Name", func(t *testing.T) {
		db := newTestDB(t)
		m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}, CookieName: "custom_auth"})
		if err != nil {
			t.Fatalf("authority.New failed: %v", err)
		}
		m.Enable(emailpassword.New(m, m, m.Ports().Report))
		email, pass := "cookie3@example.com", "password123"
		admin, err := m.CreateUser(email, "Admin", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := emailpassword.SetPassword(m, admin.Id, pass, nil); err != nil {
			t.Fatal(err)
		}

		c := login(m, "custom_auth", email, pass)

		if c.Name != "__Host-custom_auth" {
			t.Errorf("expected cookie name '__Host-custom_auth', got %s", c.Name)
		}
	})
}

// TestNewDoesNotQueryOnConstruction prueba que construir el modulo no toca la
// base: es la regresion que este plan cierra, y en un Worker cada isolate la
// pagaba entera.
func TestNewDoesNotQueryOnConstruction(t *testing.T) {
	conn, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer conn.Close()
	db := orm.New(conn)

	// Do NOT run authority.Migrate — the 'session' table does not exist.
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if err != nil {
		t.Fatalf("authority.New failed on unmigrated DB: %v", err)
	}

	// Calling GetSession will fail because the 'session' table does not exist in the unmigrated DB.
	_, err = m.GetSession("some-id")
	if err == nil {
		t.Errorf("expected GetSession to fail on unmigrated DB")
	}
}

func TestSessionRotation(t *testing.T) {
	db := newTestDB(t)
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}, TokenTTL: 3600})
	if err != nil {
		t.Fatalf("authority.New failed: %v", err)
	}
	m.Enable(emailpassword.New(m, m, m.Ports().Report))

	userCRUD := getHandler(m, "users")
	res, err := userCRUD.Create(auth.User{Email: "rot@example.com", Name: "Rot"})
	if err != nil {
		t.Fatalf("userCRUD.Create failed: %v", err)
	}
	u := res.(auth.User)

	t.Run("RotateSession valid", func(t *testing.T) {
		sess1, _ := m.CreateSession(u.Id, "10.0.0.1", "ua1", testPolicy)

		sess2, err := m.RotateSession(sess1.Id, "10.0.0.2", "ua2")
		if err != nil {
			t.Fatalf("RotateSession failed: %v", err)
		}

		if sess2.Id == sess1.Id {
			t.Errorf("expected new session ID")
		}
		if sess2.UserId != u.Id {
			t.Errorf("expected same UserId")
		}
		if sess2.Ip != "10.0.0.2" {
			t.Errorf("expected updated IP")
		}

		// Ensure old session is gone
		_, err = m.GetSession(sess1.Id)
		if !auth.IsNotFound(err) {
			t.Errorf("expected ErrNotFound for old session, got %v", err)
		}
	})

	t.Run("RotateSession expired", func(t *testing.T) {
		sess3, _ := m.CreateSession(u.Id, "10.0.0.1", "ua1", testPolicy)
		// Manually expire
		db.RawConn().Exec("UPDATE session SET expires_at = 0 WHERE id = ?", sessionRowKey(sess3.Id))
		m, err = authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}, TokenTTL: 3600}) // Clear cache
		if err != nil {
			t.Fatalf("authority.New failed: %v", err)
		}
		m.Enable(emailpassword.New(m, m, m.Ports().Report))

		_, err := m.RotateSession(sess3.Id, "10.0.0.1", "ua1")
		if err != auth.ErrSessionExpired {
			t.Errorf("expected ErrSessionExpired, got %v", err)
		}
	})

	t.Run("RotateSession not found", func(t *testing.T) {
		_, err := m.RotateSession("nope", "10.0.0.1", "ua1")
		if !auth.IsNotFound(err) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})

	t.Run("Middleware Continuity", func(t *testing.T) {
		sessOld, _ := m.CreateSession(u.Id, "10.0.0.1", "ua1", testPolicy)
		sessNew, _ := m.RotateSession(sessOld.Id, "10.0.0.1", "ua1")

		ctxOld := &mock.Context{}
		ctxOld.SetCookie(backend.Cookie{Name: "__Host-session", Value: sessOld.Id})
		var authID string
		m.Authenticate()(func(c router.Context) {
			authID = c.UserID()
		})(ctxOld)
		if authID != "" {
			t.Errorf("expected empty identity for old session")
		}

		ctxNew := &mock.Context{}
		ctxNew.SetCookie(backend.Cookie{Name: "__Host-session", Value: sessNew.Id})
		m.Authenticate()(func(c router.Context) {
			authID = c.UserID()
		})(ctxNew)
		if authID != u.Id {
			t.Errorf("expected identity %s for new session, got %q", u.Id, authID)
		}
	})
}

func TestPasswordHook(t *testing.T) {
	db := newTestDB(t)

	errHook := errors.New("custom password hook error")
	hook := func(password string) error {
		if strings.Contains(password, "bad") {
			return errHook
		}
		return nil
	}
	cfg := auth.Config{IDs: testIDs, Events: &mockPublisher{}}
	m, err := authority.New(db, cfg)
	if err != nil {
		t.Fatalf("authority.New failed: %v", err)
	}
	m.Enable(emailpassword.New(m, m, m.Ports().Report))

	userCRUD := getHandler(m, "users")
	resU, err := userCRUD.Create(auth.User{Email: "hook@example.com", Name: "Hook"})
	if err != nil {
		t.Fatalf("userCRUD.Create failed: %v", err)
	}
	u := resU.(auth.User)
	_ = emailpassword.SetPassword(m, u.Id, "goodpass123", hook) // Baseline

	t.Run("Hook rejection", func(t *testing.T) {
		err := emailpassword.SetPassword(m, u.Id, "thisisbadpass", hook)
		if err != errHook {
			t.Errorf("expected custom hook error, got %v", err)
		}

		// Old password should still work
		if err := emailpassword.CheckPassword(m, u.Id, "goodpass123"); err != nil {
			t.Errorf("expected old password to still be valid")
		}
	})

	t.Run("Hook success", func(t *testing.T) {
		err := emailpassword.SetPassword(m, u.Id, "thisisokpass", hook)
		if err != nil {
			t.Errorf("expected nil, got %v", err)
		}

		if err := emailpassword.CheckPassword(m, u.Id, "thisisokpass"); err != nil {
			t.Errorf("expected new password to work")
		}
	})

	t.Run("Length runs before hook", func(t *testing.T) {
		err := emailpassword.SetPassword(m, u.Id, "bad", hook) // short and "bad"
		if err != auth.ErrWeakPassword {
			t.Errorf("expected ErrWeakPassword, got %v", err)
		}
	})
}
