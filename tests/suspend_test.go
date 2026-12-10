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

// The session table keeps the SHA-256 of each id, never the id the cookie carries: whoever reads a copy of the table
// (a backup) cannot use a live session (SECURITY M1).
func TestSessionStore_KeepsOnlyTheHash(t *testing.T) {
	db := newTestDB(t)
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := m.CreateUser("ana@example.com", "Ana", "")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := m.CreateSession(u.Id, "10.0.0.1", "ua", testPolicy)
	if err != nil {
		t.Fatal(err)
	}
	var rows authority.SessionList
	err = db.Query(&authority.Session{}).Where(authority.Session_.UserId).Eq(u.Id).ReadList(&rows)
	if err != nil || len(rows) != 1 {
		t.Fatalf("session rows = %d, %v; want 1", len(rows), err)
	}
	if rows[0].Id == sess.Id {
		t.Fatal("the session table holds the id the cookie carries")
	}
	if rows[0].Id != sessionRowKey(sess.Id) {
		t.Errorf("the session row id = %q, want the SHA-256 of the cookie's id", rows[0].Id)
	}
	if _, err := m.GetSession(sess.Id); err != nil {
		t.Errorf("the cookie's id must still open its session: %v", err)
	}
	if _, err := m.GetSession(rows[0].Id); err == nil {
		t.Error("the stored hash must not open a session")
	}
}
