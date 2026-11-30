//go:build !wasm

package tests

import (
	"testing"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
)

// newSuspendModule builds authority over a fresh database with one active user.
func newSuspendModule(t *testing.T) (*authority.Module, auth.User) {
	t.Helper()
	m, err := authority.New(newTestDB(t), auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := getHandler(m, "users").Create(auth.User{Email: "ana@example.com", Name: "Ana"})
	if err != nil {
		t.Fatal(err)
	}
	return m, res.(auth.User)
}


// Every mode gets its session from authority.CreateSession: refusing there refuses them all.
func TestSuspend_NoSessionForSuspendedUser(t *testing.T) {
	m, u := newSuspendModule(t)
	if err := m.SuspendUser(u.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSession(u.Id, "10.0.0.1", "ua", testPolicy); err != auth.ErrSuspended {
		t.Fatalf("CreateSession for a suspended user = %v, want %v", err, auth.ErrSuspended)
	}
	if err := m.ReactivateUser(u.Id); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateSession(u.Id, "10.0.0.1", "ua", testPolicy); err != nil {
		t.Fatalf("CreateSession after reactivating = %v, want a session", err)
	}
}

func TestSuspend_EndsOpenSessions(t *testing.T) {
	m, u := newSuspendModule(t)
	first, err := m.CreateSession(u.Id, "10.0.0.1", "ua", testPolicy)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.CreateSession(u.Id, "10.0.0.2", "ua", testPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SuspendUser(u.Id); err != nil {
		t.Fatal(err)
	}
	for _, s := range []auth.Session{first, second} {
		if _, err := m.GetSession(s.Id); err == nil {
			t.Errorf("session %s of a suspended user still answers", s.Ip)
		}
	}
}

func TestSuspend_UnknownUserGetsNoSession(t *testing.T) {
	m, _ := newSuspendModule(t)
	if _, err := m.CreateSession("nobody", "10.0.0.1", "ua", testPolicy); err == nil {
		t.Fatal("CreateSession for a user that does not exist must fail")
	}
}
