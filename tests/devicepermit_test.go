package tests

import (
	"testing"

	"webtyp.com/auth/devicepermit"
	permitbackend "webtyp.com/auth/devicepermit/backend"
	"webtyp.com/base64"
	"webtyp.com/crypto/asym"
	"webtyp.com/json"
	"webtyp.com/ddl"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/router/backend/mock"
	"webtyp.com/securityevent"
)

// permitEnv is authority with devicepermit.Mode enabled, one active person and the key their device made.
type permitEnv struct {
	*modeEnv
	userID   string
	priv     []byte
	permitID string
}

func newPermitEnv(t *testing.T) *permitEnv {
	t.Helper()
	e := newModeEnv(t)
	if err := (permitbackend.Mode{}).Migrate(e.m.Ports().DB.RawConn(), e.m.Ports().DB.RawConn().(ddl.Compiler)); err != nil {
		t.Fatal(err)
	}
	e.mount(t, permitbackend.Mode{})
	u, err := e.m.CreateUser("ana@example.com", "Ana", "")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := asym.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := &mock.Context{InMethod: "POST", InPath: devicepermit.PathPermit, InBody: []byte(`{"public_key":"` + base64.URLEncode(pub) + `"}`)}
	ctx.SetHeader("Content-Type", "application/json")
	ctx.SetUserID(u.Id)
	e.r.Invoke("POST", devicepermit.PathPermit, ctx)
	if ctx.Status != 0 && ctx.Status != 200 {
		t.Fatalf("register = %d %s", ctx.Status, ctx.ResponseBody())
	}
	var answer devicepermit.Answer
	if err := json.Decode(ctx.ResponseBody(), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.ID == "" {
		t.Fatalf("register answered no permit id: %s", ctx.ResponseBody())
	}
	return &permitEnv{modeEnv: e, userID: u.Id, priv: priv, permitID: answer.ID}
}

// signed is a write request signed with the device key, as dbsync sends a queued write.
func (e *permitEnv) signed(t *testing.T, method, path, key string, body []byte) *mock.Context {
	t.Helper()
	sig, err := asym.SignCompact(devicepermit.Message(method, path, "", key, body), e.priv)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &mock.Context{InMethod: method, InPath: path, InBody: body}
	ctx.SetHeader(devicepermit.Header, devicepermit.Value(e.permitID, base64.URLEncode(sig)))
	if key != "" {
		ctx.SetHeader(router.HeaderIdempotencyKey, key)
	}
	return ctx
}

// whoIs runs the app's Authenticate middleware on ctx and answers who the request was.
func (e *permitEnv) whoIs(ctx router.Context) string {
	who := "not reached"
	e.m.Authenticate()(func(c router.Context) { who = c.UserID() })(ctx)
	return who
}

const writePath = "/api/clinical_encounter/encounter"

// A write signed on the device is its author's, with no session at all.
func TestDevicePermit_SignedWriteIsItsAuthor(t *testing.T) {
	e := newPermitEnv(t)
	ctx := e.signed(t, "POST", writePath, "m1", []byte(`{"note":"dolor"}`))
	if who := e.whoIs(ctx); who != e.userID {
		t.Fatalf("signed write is %q, want the author %q", who, e.userID)
	}
}

// Whatever was not signed on the device is nobody's: another body, a read, no key, an unknown permit.
func TestDevicePermit_RefusesWhatTheDeviceDidNotSign(t *testing.T) {
	e := newPermitEnv(t)
	tampered := e.signed(t, "POST", writePath, "m1", []byte(`{"note":"dolor"}`))
	tampered.InBody = []byte(`{"note":"otra cosa"}`)
	read := e.signed(t, "GET", writePath, "m1", nil)
	noKey := e.signed(t, "POST", writePath, "", []byte(`{}`))
	unknown := e.signed(t, "POST", writePath, "m1", []byte(`{}`))
	unknown.SetHeader(devicepermit.Header, devicepermit.Value("other", "c2ln"))
	for name, ctx := range map[string]*mock.Context{"another body": tampered, "a read": read, "no key": noKey, "unknown permit": unknown} {
		if who := e.whoIs(ctx); who != "" {
			t.Errorf("%s is %q, want nobody", name, who)
		}
	}
	if !hasSecurityEvent(e.pub.SecurityEvents(), securityevent.LoginFailed, "bad permit signature") {
		t.Errorf("a tampered body was not reported: %+v", e.pub.SecurityEvents())
	}
}

// After Until, or once the person is suspended, what the device signed is no longer delivered.
func TestDevicePermit_EndsWithItsDaysOrTheAccount(t *testing.T) {
	e := newPermitEnv(t)
	db := e.m.Ports().DB
	if err := db.Update(&devicepermit.DevicePermit{Id: e.permitID, UserId: e.userID, Until: 1}, orm.Eq(devicepermit.DevicePermit_.Id, e.permitID)); err != nil {
		t.Fatal(err)
	}
	if who := e.whoIs(e.signed(t, "POST", writePath, "m1", []byte(`{}`))); who != "" {
		t.Fatalf("expired permit delivered as %q", who)
	}

	e2 := newPermitEnv(t)
	if err := e2.m.SuspendUser(e2.userID); err != nil {
		t.Fatal(err)
	}
	if who := e2.whoIs(e2.signed(t, "POST", writePath, "m1", []byte(`{}`))); who != "" {
		t.Fatalf("suspended person's permit delivered as %q", who)
	}
}

// Only a signed-in person registers a permit, and only a P-256 public key.
func TestDevicePermit_RegisterNeedsASessionAndAKey(t *testing.T) {
	e := newPermitEnv(t)
	anon := &mock.Context{InMethod: "POST", InPath: devicepermit.PathPermit, InBody: []byte(`{"public_key":"x"}`)}
	e.r.Invoke("POST", devicepermit.PathPermit, anon)
	if anon.Status != 401 {
		t.Fatalf("anonymous register = %d, want 401", anon.Status)
	}
	bad := &mock.Context{InMethod: "POST", InPath: devicepermit.PathPermit, InBody: []byte(`{"public_key":"` + base64.URLEncode([]byte("not a key")) + `"}`)}
	bad.SetHeader("Content-Type", "application/json")
	bad.SetUserID(e.userID)
	e.r.Invoke("POST", devicepermit.PathPermit, bad)
	if bad.Status != 400 {
		t.Fatalf("register with a bad key = %d, want 400", bad.Status)
	}
}
