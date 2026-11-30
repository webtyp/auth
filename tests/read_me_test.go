//go:build !wasm

package tests

import (
	"testing"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
	"webtyp.com/auth/me"
	"webtyp.com/crud"
	"webtyp.com/model"
	"webtyp.com/router"
)

// downCaller is a server that does not answer.
type downCaller struct{}

type unreachable struct{}

func (unreachable) Error() string         { return "no answer" }
func (unreachable) Kind() model.ErrorKind { return model.ErrorUnreachable }

func (downCaller) Call(op router.Operation, args model.Encodable, into model.Decodable, done func(error)) {
	done(unreachable{})
}
func (downCaller) Dispatch(op router.Operation, args model.Encodable) {}

// readMeFrom is me.Read for a caller that answers at once (the loopback, or a server that is down): what done
// received; it fails the test when done never ran.
func readMeFrom(t *testing.T, caller router.Caller) (me.Me, bool, error) {
	t.Helper()
	var got me.Me
	var ok, ran bool
	var err error
	me.Read(caller, func(m me.Me, o bool, e error) { got, ok, err, ran = m, o, e, true })
	if !ran {
		t.Fatal("me.Read never called done")
	}
	return got, ok, err
}

func TestReadMe_SignedInUserWithGrants(t *testing.T) {
	db := newTestDB(t)
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}, Permissions: &auth.Permissions{
		ProjectID: "main", Grants: &fakeGrants{grants: []model.Grant{{Resource: "patient", Actions: model.Read}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := m.CreateUser("ana@test.com", "Ana", "")
	got, ok, err := readMeFrom(t, crud.LoopbackActingAs(nil, u.Id, m))
	if err != nil || !ok || got.Id != u.Id {
		t.Fatalf("me.Read = %+v ok %v err %v, want Ana", got, ok, err)
	}
	if g := got.GrantList(); len(g) != 1 || !g[0].Matches("patient", model.Read) {
		t.Fatalf("grants = %+v, want patient:r", g)
	}
}

func TestReadMe_DeletedUserIsNobody(t *testing.T) {
	db := newTestDB(t)
	m, _ := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if _, ok, err := readMeFrom(t, crud.LoopbackActingAs(nil, "gone", m)); ok || err != nil {
		t.Fatalf("ok %v err %v, want nobody and no error", ok, err)
	}
}

func TestReadMe_ServerDownIsAnError(t *testing.T) {
	if _, ok, err := readMeFrom(t, downCaller{}); ok || err == nil {
		t.Fatalf("ok %v err %v, want an error so the screen says the server did not answer", ok, err)
	}
}

// The browser names the read of me through me.ModuleName, never through authority: both must name the same module.
func TestMe_ModuleNameIsAuthoritysName(t *testing.T) {
	if me.ModuleName != authority.Definition.Name {
		t.Fatalf("me.ModuleName = %q, authority.Definition.Name = %q: the browser would call a module that does not exist", me.ModuleName, authority.Definition.Name)
	}
}
