package backend

import (
	"webtyp.com/auth"
	"webtyp.com/auth/devicepermit"
	"webtyp.com/base64"
	"webtyp.com/crypto/asym"
	"webtyp.com/fmt"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/securityevent"
	"webtyp.com/time"
)

const (
	name                = "device_permit"
	separator           = " "
	methodGet           = "GET"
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
	r.Post(devicepermit.PathPermit, a.register).Authenticated().Describe("Registers the public key a device signs its queued writes with")
}

func (a *Authenticator) register(ctx router.Context) {
	in := &devicepermit.Request{}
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
	if err := a.db.Delete(&devicepermit.DevicePermit{}, orm.Lt(devicepermit.DevicePermit_.Until, int64(now))); err != nil {
		ctx.WriteStatus(statusServerError)
		return
	}
	p := &devicepermit.DevicePermit{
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
	ctx.Encode(&devicepermit.Answer{ID: p.Id, Until: int64(p.Until)})
}

// IdentifyRequest: no Header means "not this kind of request". A Header is final: a request it does not prove is
// anonymous (and reported), so a session riding along cannot rescue it. A proven request is its author, the person
// the permit speaks for, whoever is signed in on the device now.
func (a *Authenticator) IdentifyRequest(ctx router.Context) (auth.Principal, bool) {
	v := ctx.GetHeader(devicepermit.Header)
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
	p := &devicepermit.DevicePermit{}
	if err := a.db.Query(p).Where(devicepermit.DevicePermit_.Id).Eq(permitID).ReadOne(); err != nil {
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
	signed, err := asym.VerifyCompact(devicepermit.Message(ctx.Method(), ctx.Path(), ctx.RawQuery(), key, ctx.Body()), sig, pub)
	if err != nil || !signed {
		return a.reject(p.UserId, reasonSignature)
	}
	u, err := a.users.UserByID(p.UserId)
	if err != nil || u.Status != auth.StatusActive {
		return a.reject(p.UserId, reasonInactive)
	}
	return auth.Principal{UserID: p.UserId, Assurance: model.AssuranceSingleFactor}, true
}

func (a *Authenticator) reject(userID string, reason securityevent.Reason) (auth.Principal, bool) {
	// Report fails only for a Reporter not made with securityevent.New.
	_ = a.report.Report(securityevent.Event{Kind: securityevent.LoginFailed, UserID: userID, Mode: name, Reason: reason})
	return auth.Principal{}, true
}

// parseValue splits a Header value into the permit id and the base64url signature.
func parseValue(v string) (permitID, signature string, ok bool) {
	parts := fmt.Convert(v).Split(separator)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}
