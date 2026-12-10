---
PLAN: "feat: auth/devicepermit — a device delivers what a signed-in person wrote on it, signed, without a session"
EXECUTOR: local
REVIEWER: none
---

> Read AGENTS.md at the repo root before any change.
> **Local execution:** when the delivery check passes, mark this repo 🟢 local in the master's F2a row and stop. Never
> push, tag or publish: the owner publishes the whole tree at the end (skill `master-plan` «Local execution»).

# auth — devicepermit (offline-first F2a, part 2 of 3)

Master: `veltylabs/mjosefa-cms/docs/OFFLINE_FIRST_MASTER_PLAN.md` (D14, P1 answered B). Runs after `router/docs/PLAN_ANONYMOUS_401.md` (an anonymous caller gets 401) and `rpc` part 1
(`rpc/docs/PLAN_DELIVERY_PERMIT.md`); `dbsync` part 3 follows. `auth/tests/go.mod`: `replace webtyp.com/router => ../../router`.

## Why

A doctor writes without network, signs out and leaves; the server comes back at night. What she wrote must reach the
server as **hers**, with nobody signed in, and nobody who uses that PC afterwards may write anything new in her name.
A token kept on the device cannot promise the second part (whoever reads it writes as her for days). So:

- When she signs in, the device makes a P-256 key that **cannot be read out of the browser** (Web Crypto,
  `extractable: false`, kept in IndexedDB) and the server keeps the public half as a **permit**: hers, for 7 days.
- Every write is **signed when it is written** (`dbsync`, part 3) over its method, path, query, idempotency key and
  body (`devicepermit.Message`), and the signature travels in the header `Delivery-Permit: <permit id> <signature>`.
- The server accepts a signed write without a session as its author; a wrong signature, a read, a write without an
  idempotency key, an unknown or expired permit, or a suspended account is anonymous and reported.
- When she signs out, or the day ends, the device **forgets the key**: what was signed is still delivered; nothing new
  can be signed.

## Tools

```bash
go install webtyp.com/devflow/cmd/gotest@latest
go install webtyp.com/definitionc/cmd/definitionc@latest
go install webtyp.com/lang/cmd/langc@latest
export PATH="$PATH:$(go env GOPATH)/bin"
```

Environment: `GOPRIVATE=webtyp.com/*,github.com/veltylabs/*`, `GOFLAGS=-mod=mod`, `go mod tidy` before
`definitionc`. Never write a `go.sum` line by hand; never edit `definition_gen.go` by hand. `auth` needs the local
`rpc` only through `dbsync`: no `replace` here.

## Ecosystem search

- `auth.RequestIdentifier` (`auth/user.go:155`) and `authority.resolve` (`auth/authority/middleware.go:45`): an
  authenticator that recognises its own header decides before any session. **Reuse**: no change to `authority`.
- `auth/clientassertion`: the same shape (a client signs with its private key, the server verifies with the registered
  public key) for machine clients, signed at send time. **Prior art**; its JWT cannot carry a body hash, and a permit
  signs days before sending.
- `crypto/asym.VerifyCompact` (`crypto/asym/compact.go`, native `crypto/ecdsa`) verifies Web Crypto's r||s signature.
  **Reuse.** `asym.SignCompact` takes the key as bytes: a non-extractable key has none, so the browser signs with
  `crypto.subtle` directly (`frontend`).
- `await.Promise` / `await.Event` (`webtyp/await`): wait for a promise or an IndexedDB request inside a goroutine.
  **Reuse.**

## Design gate

1. **Prior art:** `clientassertion` (RFC 7523 private_key_jwt); WebAuthn keeps a non-extractable key per site;
   HTTP Message Signatures (RFC 9421) sign method, path and body digest.
2. **Novice-name test:** `devicepermit.Mode{}` (a permit for this device), `frontend.Renew`, `frontend.Forget`,
   `frontend.Signer`, header `Delivery-Permit`.
3. **Complexity ledger:** +1 package (+1 browser package), +1 table (`device_permit`), +1 route (`POST /devicepermit`);
   no change to `authority` or to any other mode.
4. **Where it belongs:** who a request is = `auth`; it is a mode the app lists in `App.SignIn`, like `passkey`.
5. **What it deletes:** nothing.

## Public API added

```go
package devicepermit
const Header = "Delivery-Permit"; const PathPermit = "/devicepermit"; const DefaultDays = 7
func Message(method, path, query, key string, body []byte) []byte
func Value(permitID, signature string) string
type Mode struct{ Days int }                       // auth.Mode + auth.ModeWithTables
type Request struct{ PublicKey string }; type Answer struct{ ID string; Until int64 }
var ErrPortsIncomplete

package frontend   // browser only (syscall/js)
func Renew(origin, userID, day string, done func(err error))
func Forget(userID string, done func(err error))
type Signer struct{ UserID string; Today func() string }   // dbsync.Signer
```

## Stage 1 — the table, then `definitionc`

New `devicepermit/definition.go`:

```go
package devicepermit

import "webtyp.com/model"

// DevicePermitModel is one device's permit to deliver what a person wrote on it: the public half of a key that only
// that device holds, whose person it speaks for, and until when it is accepted.
var DevicePermitModel = model.Definition{
	Name: "device_permit",
	Fields: model.Fields{
		{Name: "id", Type: model.Text(), DB: &model.FieldDB{PK: true}},
		{Name: "user_id", Type: model.Text()},
		{Name: "public_key", Type: model.Text()}, // base64url SPKI DER of a P-256 key
		{Name: "created_at", Type: model.UnixTime()},
		{Name: "until", Type: model.UnixTime()},
	},
}
```

Run `go mod tidy && definitionc` in the repo root: it writes `devicepermit/definition_gen.go` (`DevicePermit`,
`DevicePermit_`, `ReadAllDevicePermit`).

## Stage 2 — the server side (apply exactly)

New `devicepermit/devicepermit.go`:

```go
// Package devicepermit lets a device deliver later what a person wrote on it while signed in, without a session
// (D14 of the offline-first master plan): when the person signs in, the device makes a key that never leaves it and
// the server keeps the public half as a permit of that person; every change written on the device is signed when it
// is written, and the server accepts a signed change without a session until the permit ends. When the person signs
// out, or the day ends, the device forgets the key: what was already signed is still delivered, and nothing new can
// be signed in their name.
//
// The server side is the sign-in mode Mode (a request identifier, like clientassertion); the browser side is
// devicepermit/frontend.
package devicepermit

import (
	"webtyp.com/fmt"
	"webtyp.com/model"
)

// Header carries the permit and the signature of one request: "<permit id> <base64url signature>".
const Header = "Delivery-Permit"

// PathPermit is where a signed-in device registers the public half of its key (POST).
const PathPermit = "/devicepermit"

// DefaultDays is how long a permit delivers when Mode.Days is 0 (D14).
const DefaultDays = 7

const (
	name      = "device_permit"
	separator = " "
	lineBreak = '\n'
)

// Message is what a device signs and the server verifies for one request: method, path, query and idempotency key,
// one per line, then the body as sent. A signature never fits another request: another path, another body or a
// read is another message.
//
//	devicepermit.Message("POST", "/api/clinical_encounter/encounter", "", mutationID, body)
func Message(method, path, query, key string, body []byte) []byte {
	m := make([]byte, 0, len(method)+len(path)+len(query)+len(key)+4+len(body))
	for _, part := range []string{method, path, query, key} {
		m = append(m, part...)
		m = append(m, lineBreak)
	}
	return append(m, body...)
}

// Value is the Header value of a signed request.
func Value(permitID, signature string) string { return permitID + separator + signature }

// parseValue splits a Header value into the permit id and the base64url signature.
func parseValue(v string) (permitID, signature string, ok bool) {
	parts := fmt.Convert(v).Split(separator)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// Request is what a device sends to PathPermit: the public half of its new key.
type Request struct {
	PublicKey string // base64url SPKI DER of a P-256 key
}

func (r *Request) IsNil() bool                      { return r == nil }
func (r *Request) EncodeFields(w model.FieldWriter) { w.String(keyPublicKey, r.PublicKey) }
func (r *Request) DecodeFields(f model.FieldReader) { r.PublicKey, _ = f.String(keyPublicKey) }

// Answer is what PathPermit answers: the permit's id, which the device sends with every signed request, and until
// when it is accepted.
type Answer struct {
	ID    string
	Until int64 // Unix seconds
}

func (a *Answer) IsNil() bool { return a == nil }
func (a *Answer) EncodeFields(w model.FieldWriter) {
	w.String(keyID, a.ID)
	w.Int(keyUntil, a.Until)
}
func (a *Answer) DecodeFields(f model.FieldReader) {
	a.ID, _ = f.String(keyID)
	a.Until, _ = f.Int(keyUntil)
}

const (
	keyPublicKey = "public_key"
	keyID        = "id"
	keyUntil     = "until"
)
```

New `devicepermit/mode.go`:

```go
package devicepermit

import (
	"webtyp.com/auth"
	"webtyp.com/ddl"
	"webtyp.com/fmt"
	"webtyp.com/model"
)

// Mode lets a device deliver what a signed-in person wrote on it after they sign out, for Days. It adds no way to
// sign in: list it beside the modes that do.
//
//	SignIn: []auth.Mode{trustedip.Mode{Devices: staffmanager.Definition}, devicepermit.Mode{}}
type Mode struct {
	Days int // how long a permit delivers; 0 = DefaultDays
}

// Build makes the request identifier with the pieces of p.
func (k Mode) Build(p auth.Ports) (auth.Authenticator, error) {
	if p.DB == nil || p.IDs == nil || p.Identities == nil {
		return nil, ErrPortsIncomplete
	}
	if k.Days < 0 {
		return nil, fmt.Err(errMsgNegativeDays, k.Days)
	}
	days := k.Days
	if days == 0 {
		days = DefaultDays
	}
	return &Authenticator{db: p.DB, ids: p.IDs, users: p.Identities, report: p.Report, days: days}, nil
}

// Migrate creates the device_permit table; the app's migration calls it because this mode keeps a table.
func (Mode) Migrate(conn ddl.Execer, c ddl.Compiler) error {
	sorted, err := ddl.TopologicalSort([]model.Model{&DevicePermit{}})
	if err != nil {
		return err
	}
	return ddl.New(conn, c).Sync(sorted...)
}

var (
	_ auth.Mode           = Mode{}
	_ auth.ModeWithTables = Mode{}
)
```

New `devicepermit/errors.go`:

```go
package devicepermit

import "webtyp.com/fmt"

// ErrPortsIncomplete: the composition root gave Build no database, ids or users.
var ErrPortsIncomplete = fmt.Err("devicepermit: Ports needs DB, IDs and Identities")

const errMsgNegativeDays = "devicepermit: Mode.Days cannot be negative:"

// Reasons a signed request is refused (securityevent.LoginFailed).
const (
	reasonMalformed = "malformed permit"
	reasonNoKey     = "permit without idempotency key"
	reasonRead      = "permit on a read"
	reasonUnknown   = "unknown permit"
	reasonExpired   = "expired permit"
	reasonSignature = "bad permit signature"
	reasonInactive  = "permit of an inactive account"
)
```

New `devicepermit/permit.go`:

```go
package devicepermit

import (
	"webtyp.com/auth"
	"webtyp.com/base64"
	"webtyp.com/crypto/asym"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/securityevent"
	"webtyp.com/time"
)

const (
	secondsPerDay       = 24 * 60 * 60
	statusBadRequest    = 400
	statusServerError   = 500
	compactSignatureLen = 64
)

// Authenticator registers device permits and identifies the requests they sign.
type Authenticator struct {
	db     *orm.DB
	ids    model.IDGenerator
	users  auth.IdentityStore
	report securityevent.Reporter
	days   int
}

var (
	_ auth.Authenticator     = (*Authenticator)(nil)
	_ auth.RequestIdentifier = (*Authenticator)(nil)
)

func (a *Authenticator) Name() string { return name }

// Mount registers PathPermit: only a signed-in person gets a permit, and only for themselves.
func (a *Authenticator) Mount(r router.Router) {
	r.Post(PathPermit, a.register).Authenticated().Describe("Registers the public key a device signs its queued writes with")
}

func (a *Authenticator) register(ctx router.Context) {
	in := &Request{}
	if err := ctx.Decode(in); err != nil {
		ctx.WriteStatus(statusBadRequest)
		return
	}
	pub, err := base64.URLDecode(in.PublicKey)
	if err != nil {
		ctx.WriteStatus(statusBadRequest)
		return
	}
	if _, err := asym.VerifyCompact(nil, make([]byte, compactSignatureLen), pub); err != nil { // not a P-256 key
		ctx.WriteStatus(statusBadRequest)
		return
	}
	now := time.NowUnix()
	if err := a.db.Delete(&DevicePermit{}, orm.Lt(DevicePermit_.Until, int64(now))); err != nil {
		ctx.WriteStatus(statusServerError)
		return
	}
	p := &DevicePermit{
		Id:        a.ids.NewID(),
		UserId:    ctx.UserID(),
		PublicKey: in.PublicKey,
		CreatedAt: now,
		Until:     now + time.Unix(a.days*secondsPerDay),
	}
	if err := a.db.Create(p); err != nil {
		ctx.WriteStatus(statusServerError)
		return
	}
	ctx.Encode(&Answer{ID: p.Id, Until: int64(p.Until)})
}

// IdentifyRequest: no Header means "not this kind of request". A Header is final: a request it does not prove is
// anonymous (and reported), so a session riding along cannot rescue it. A proven request is its author, the person
// the permit speaks for, whoever is signed in on the device now.
func (a *Authenticator) IdentifyRequest(ctx router.Context) (auth.Principal, bool) {
	v := ctx.GetHeader(Header)
	if v == "" {
		return auth.Principal{}, false
	}
	permitID, sig64, ok := parseValue(v)
	if !ok {
		return a.reject("", reasonMalformed)
	}
	key := ctx.GetHeader(router.HeaderIdempotencyKey)
	if key == "" {
		return a.reject("", reasonNoKey)
	}
	if ctx.Method() == methodGet {
		return a.reject("", reasonRead)
	}
	p := &DevicePermit{}
	if err := a.db.Query(p).Where(DevicePermit_.Id).Eq(permitID).ReadOne(); err != nil {
		return a.reject("", reasonUnknown)
	}
	if time.NowUnix() >= p.Until {
		return a.reject(p.UserId, reasonExpired)
	}
	pub, err := base64.URLDecode(p.PublicKey)
	if err != nil {
		return a.reject(p.UserId, reasonUnknown)
	}
	sig, err := base64.URLDecode(sig64)
	if err != nil {
		return a.reject(p.UserId, reasonMalformed)
	}
	signed, err := asym.VerifyCompact(Message(ctx.Method(), ctx.Path(), ctx.RawQuery(), key, ctx.Body()), sig, pub)
	if err != nil || !signed {
		return a.reject(p.UserId, reasonSignature)
	}
	u, err := a.users.UserByID(p.UserId)
	if err != nil || u.Status != auth.StatusActive {
		return a.reject(p.UserId, reasonInactive)
	}
	return auth.Principal{UserID: p.UserId, Assurance: model.AssuranceSingleFactor}, true
}

const methodGet = "GET"

func (a *Authenticator) reject(userID string, reason securityevent.Reason) (auth.Principal, bool) {
	// Report fails only for a Reporter not made with securityevent.New.
	_ = a.report.Report(securityevent.Event{Kind: securityevent.LoginFailed, UserID: userID, Mode: name, Reason: reason})
	return auth.Principal{}, true
}
```

## Stage 3 — server tests

New `tests/devicepermit_test.go` (uses `newModeEnv`, `mount`, `hasSecurityEvent` of this folder):

```go
package tests

import (
	"testing"

	"webtyp.com/auth/devicepermit"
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
	if err := (devicepermit.Mode{}).Migrate(e.m.Ports().DB.RawConn(), e.m.Ports().DB.RawConn().(ddl.Compiler)); err != nil {
		t.Fatal(err)
	}
	e.mount(t, devicepermit.Mode{})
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
```

## Stage 4 — the browser side

New `devicepermit/frontend/frontend.go` (no build tag: the folder is browser-only, skill `project-layout` «Sides»):

```go
// Package frontend is the browser side of devicepermit: it makes this device's key for a signed-in person, keeps it
// where no script can read it out (a non-extractable Web Crypto key in IndexedDB), signs every write dbsync queues,
// and forgets the key when the person signs out or the day ends.
package frontend

import (
	"syscall/js"

	"webtyp.com/auth/devicepermit"
	"webtyp.com/await"
	"webtyp.com/base64"
	"webtyp.com/fetch"
	"webtyp.com/fmt"
	"webtyp.com/json"
)

const (
	dbName      = "devicepermit"
	dbVersion   = 1
	storeName   = "keys"
	fieldPermit = "permit"
	fieldKey    = "key"
	fieldDay    = "day"
	statusOK    = 200
)

const (
	errMsgNoWebCrypto = "devicepermit: this page has no Web Crypto (crypto.subtle); serve it over https"
	errMsgNoKey       = "devicepermit: this device has no key for this person; sign in again"
	errMsgOtherDay    = "devicepermit: the key on this device is from another day; sign in again"
	errMsgRegister    = "devicepermit: the server did not register the key:"
)

// Renew makes a new key for userID on this device, registers its public half at origin+devicepermit.PathPermit (the
// person must be signed in) and keeps it as the key of day, replacing the one before. What the old key signed keeps
// its permit until that permit ends. done runs once, from another goroutine.
//
//	frontend.Renew("", who.Id, zone.Date(time.NowUnix()), func(err error) { … })
func Renew(origin, userID, day string, done func(err error)) {
	go func() { done(renew(origin, userID, day)) }()
}

func renew(origin, userID, day string) error {
	subtle, err := webCrypto()
	if err != nil {
		return err
	}
	pair, err := await.Promise(subtle.Call("generateKey", ecdsaP256(), false, usages()))
	if err != nil {
		return err
	}
	spki, err := await.Promise(subtle.Call("exportKey", "spki", pair.Get("publicKey")))
	if err != nil {
		return err
	}
	permitID, err := register(origin, base64.URLEncode(bytesFromJS(spki)))
	if err != nil {
		return err
	}
	return keep(userID, permitID, day, pair.Get("privateKey"))
}

// register sends the public key and answers the permit id.
func register(origin, publicKey string) (string, error) {
	var body []byte
	if err := json.Encode(&devicepermit.Request{PublicKey: publicKey}, &body); err != nil {
		return "", err
	}
	type result struct {
		status int
		body   []byte
		err    error
	}
	ch := make(chan result, 1)
	fetch.Post(origin + devicepermit.PathPermit).ContentTypeJSON().Body(body).Send(func(resp *fetch.Response, err error) {
		if err != nil {
			ch <- result{err: err}
			return
		}
		ch <- result{status: resp.Status, body: resp.Body()}
	})
	r := <-ch
	if r.err != nil {
		return "", r.err
	}
	if r.status != statusOK {
		return "", fmt.Err(errMsgRegister, r.status)
	}
	a := &devicepermit.Answer{}
	if err := json.Decode(r.body, a); err != nil {
		return "", err
	}
	return a.ID, nil
}

// Forget deletes userID's key on this device: nothing new can be signed in their name. done runs once, from another
// goroutine.
//
//	frontend.Forget(who.Id, func(err error) { … })
func Forget(userID string, done func(err error)) {
	go func() { done(forget(userID)) }()
}

func forget(userID string) error {
	store, err := openStore("readwrite")
	if err != nil {
		return err
	}
	_, err = await.Event(store.Call("delete", userID), "success", "error")
	return err
}

// Signer signs with UserID's key on this device; it is a dbsync.Signer. A key made on another day than Today is
// forgotten and nothing is signed (D5: a person works offline only on the day they signed in).
//
//	dbsync.ClientConfig{…, Signer: frontend.Signer{UserID: who.Id, Today: func() string { return zone.Date(time.NowUnix()) }}}
type Signer struct {
	UserID string
	Today  func() string // the installation's date now ("2026-12-09")
}

// Sign signs one request as dbsync will send it; done runs once, from another goroutine.
func (s Signer) Sign(method, path, query, key string, body []byte, done func(header, value string, err error)) {
	go func() {
		value, err := s.sign(devicepermit.Message(method, path, query, key, body))
		if err != nil {
			done("", "", err)
			return
		}
		done(devicepermit.Header, value, nil)
	}()
}

func (s Signer) sign(message []byte) (string, error) {
	subtle, err := webCrypto()
	if err != nil {
		return "", err
	}
	rec, err := read(s.UserID)
	if err != nil {
		return "", err
	}
	if !rec.Truthy() {
		return "", fmt.Err(errMsgNoKey)
	}
	if rec.Get(fieldDay).String() != s.Today() {
		if err := forget(s.UserID); err != nil {
			return "", err
		}
		return "", fmt.Err(errMsgOtherDay)
	}
	sig, err := await.Promise(subtle.Call("sign", ecdsaSHA256(), rec.Get(fieldKey), bytesToJS(message)))
	if err != nil {
		return "", err
	}
	return devicepermit.Value(rec.Get(fieldPermit).String(), base64.URLEncode(bytesFromJS(sig))), nil
}

// keep stores userID's key: the permit id, the CryptoKey itself (IndexedDB keeps a CryptoKey as is, still
// non-extractable) and the day it was made.
func keep(userID, permitID, day string, key js.Value) error {
	store, err := openStore("readwrite")
	if err != nil {
		return err
	}
	rec := js.Global().Get("Object").New()
	rec.Set(fieldPermit, permitID)
	rec.Set(fieldKey, key)
	rec.Set(fieldDay, day)
	_, err = await.Event(store.Call("put", rec, userID), "success", "error")
	return err
}

// read is userID's stored record; undefined when there is none.
func read(userID string) (js.Value, error) {
	store, err := openStore("readonly")
	if err != nil {
		return js.Value{}, err
	}
	req := store.Call("get", userID)
	if _, err := await.Event(req, "success", "error"); err != nil {
		return js.Value{}, err
	}
	return req.Get("result"), nil
}

// openStore opens the keys store in a new transaction of mode ("readonly", "readwrite").
func openStore(mode string) (js.Value, error) {
	req := js.Global().Get("indexedDB").Call("open", dbName, dbVersion)
	upgrade := js.FuncOf(func(js.Value, []js.Value) any {
		req.Get("result").Call("createObjectStore", storeName)
		return nil
	})
	defer upgrade.Release()
	req.Set("onupgradeneeded", upgrade)
	if _, err := await.Event(req, "success", "error"); err != nil {
		return js.Value{}, err
	}
	return req.Get("result").Call("transaction", storeName, mode).Call("objectStore", storeName), nil
}

func webCrypto() (js.Value, error) {
	c := js.Global().Get("crypto")
	if !c.Truthy() || !c.Get("subtle").Truthy() {
		return js.Value{}, fmt.Err(errMsgNoWebCrypto)
	}
	return c.Get("subtle"), nil
}

func ecdsaP256() js.Value {
	o := js.Global().Get("Object").New()
	o.Set("name", "ECDSA")
	o.Set("namedCurve", "P-256")
	return o
}

func ecdsaSHA256() js.Value {
	o := js.Global().Get("Object").New()
	o.Set("name", "ECDSA")
	o.Set("hash", "SHA-256")
	return o
}

func usages() js.Value {
	a := js.Global().Get("Array").New(2)
	a.SetIndex(0, "sign")
	a.SetIndex(1, "verify")
	return a
}

func bytesToJS(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

// bytesFromJS copies an ArrayBuffer (what crypto.subtle resolves to).
func bytesFromJS(buf js.Value) []byte {
	a := js.Global().Get("Uint8Array").New(buf)
	b := make([]byte, a.Get("length").Int())
	js.CopyBytesToGo(b, a)
	return b
}
```

New `devicepermit/frontend/frontend_test.go` (`gotest` runs it in the browser; each test uses its own person):

```go
package frontend

import (
	"testing"

	"webtyp.com/auth/devicepermit"
	"webtyp.com/await"
	"webtyp.com/base64"
	"webtyp.com/crypto/asym"
)

const today = "2026-12-09"

// newKey makes and keeps a key for userID as Renew does, without a server, and returns its public half.
func newKey(t *testing.T, userID, permitID string) []byte {
	t.Helper()
	subtle, err := webCrypto()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := await.Promise(subtle.Call("generateKey", ecdsaP256(), false, usages()))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := await.Promise(subtle.Call("exportKey", "spki", pair.Get("publicKey")))
	if err != nil {
		t.Fatal(err)
	}
	if err := keep(userID, permitID, today, pair.Get("privateKey")); err != nil {
		t.Fatal(err)
	}
	return bytesFromJS(spki)
}

type signed struct {
	header, value string
	err           error
}

func signNow(s Signer, body []byte) signed {
	ch := make(chan signed, 1)
	s.Sign("POST", "/api/notes/note", "", "m1", body, func(h, v string, err error) { ch <- signed{h, v, err} })
	return <-ch
}

func onDay(userID, day string) Signer { return Signer{UserID: userID, Today: func() string { return day }} }

// What the device signs, the server verifies with the public half; another body does not verify.
func TestSigner_ServerVerifiesWhatItSigned(t *testing.T) {
	pub := newKey(t, "u1", "p1")
	body := []byte(`{"text":"hola"}`)
	got := signNow(onDay("u1", today), body)
	if got.err != nil || got.header != devicepermit.Header {
		t.Fatalf("Sign = %q, %v; want header %q", got.header, got.err, devicepermit.Header)
	}
	if len(got.value) < 3 || got.value[:3] != "p1 " {
		t.Fatalf("value %q does not name permit p1", got.value)
	}
	sig, err := base64.URLDecode(got.value[3:])
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := asym.VerifyCompact(devicepermit.Message("POST", "/api/notes/note", "", "m1", body), sig, pub); err != nil || !ok {
		t.Fatalf("server verify = %v, %v; want true", ok, err)
	}
	if ok, _ := asym.VerifyCompact(devicepermit.Message("POST", "/api/notes/note", "", "m1", []byte(`{}`)), sig, pub); ok {
		t.Fatal("the signature verifies another body")
	}
}

// A key made on another day signs nothing and is forgotten.
func TestSigner_KeyFromAnotherDayIsForgotten(t *testing.T) {
	newKey(t, "u2", "p2")
	if got := signNow(onDay("u2", "2026-12-10"), []byte(`{}`)); got.err == nil {
		t.Fatal("a key from yesterday signed")
	}
	if rec, err := read("u2"); err != nil || rec.Truthy() {
		t.Fatalf("the old key is still on the device (err %v)", err)
	}
}

// After Forget nothing new is signed in that person's name.
func TestForget_NothingNewIsSigned(t *testing.T) {
	newKey(t, "u3", "p3")
	done := make(chan error, 1)
	Forget("u3", func(err error) { done <- err })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := signNow(onDay("u3", today), []byte(`{}`)); got.err == nil {
		t.Fatal("signed after Forget")
	}
}

// The kept key cannot be read out of the browser: whoever opens the database gets a key it can only use here.
func TestKey_CannotBeReadOut(t *testing.T) {
	newKey(t, "u4", "p4")
	rec, err := read("u4")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Get(fieldKey).Get("extractable").Bool() {
		t.Fatal("the kept key is extractable")
	}
}
```

## Stage 5 — translations

`langc sync .` in the repo root, then fill every empty value it reports in `lang.json` (the new `fmt.Err` texts of
`errors.go` and `frontend.go`). Zero untranslated keys and zero reuse warnings.

## Stage 6 — documentation

- `README.md`, section «Choosing the sign-in modes»: one entry: «`devicepermit.Mode{}` — not a way to sign in: lets a device deliver,
  for 7 days, what a signed-in person wrote on it while offline, signed with a key that never leaves the device. The
  browser side is `devicepermit/frontend` (`Renew` when the person is signed in, `Forget` when they sign out,
  `Signer` for `dbsync`).»
- `docs/ARCHITECTURE.md`, in the package list after the `clientassertion` line (line 63): «- `devicepermit`: a device's
  delivery permit (`RequestIdentifier`). A `Delivery-Permit` header is final; a write it proves is its author's, whoever
  is signed in; browser side in `devicepermit/frontend`.»

## Delivery check

```bash
go mod tidy && definitionc && gotest   # in auth/: vet, race, tests ✅ (the frontend tests run in the browser)
langc sync .                           # 0 untranslated, 0 reuse warnings
grep -rn "devicepermit" authority/      # → empty: authority is not touched
grep -rn "^//go:build" devicepermit/ tests/devicepermit_test.go   # → empty: the folder picks the side, never a tag
```

If a file above already exists with `//go:build wasm` or `//go:build !wasm` (and the blank line after it), delete those two
lines: `frontend/` already keeps `frontend.go` and `frontend_test.go` out of the native passes, and no `tests/` file of this
module is browser-only, so `gotest` runs `tests/` natively.
