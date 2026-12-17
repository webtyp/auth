// Package passkey is the WebAuthn authenticator: it enrolls passkeys, and a
// verified assertion issues a step-up session (Assurance MultiFactor).
// Verifying the cryptographic response is webauthn/server's job; this package
// owns credentials, single-use challenges and the enrollment gate.
package passkey

import (
	"crypto/sha256"

	"webtyp.com/auth"
	"webtyp.com/auth/passkey/wire"
	"webtyp.com/base64"
	"webtyp.com/crypto/hmac"
	"webtyp.com/crypto/rand"
	"webtyp.com/ddl"
	"webtyp.com/fmt"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/securityevent"
	"webtyp.com/time"
	"webtyp.com/webauthn/server"
)

const (
	name = "passkey"

	purposeRegister = "register"
	purposeVerify   = "verify"
	anonymous       = ""

	challengeBytes = 32
	challengeTTL   = 300 // seconds a challenge stays valid

	invitationTTL         = 15 * 60 // 15 minutes
	maxInvitationAttempts = 5
	HeaderInvitation      = "X-Passkey-Invitation"

	ErrMsgNoSessions = "passkey: empty sessions"
)

const (
	PathRegisterOptions = wire.PathRegisterOptions
	PathRegister        = wire.PathRegister
	PathVerifyOptions   = wire.PathVerifyOptions
	PathVerify          = wire.PathVerify
	PathList            = wire.PathList
	PathDelete          = wire.PathDelete
	PathInvite          = wire.PathInvite
	PathRevoke          = wire.PathRevoke
)

// Sessions are the ports of *authority.Module this package needs.
type Sessions interface {
	auth.PrincipalReader
	auth.SessionIssuer
	auth.StepUpIssuer
}

// Module is the passkey authenticator.
type Module struct {
	db       *orm.DB
	ids      model.IDGenerator
	sessions Sessions
	report   securityevent.Reporter
	rp       server.RelyingParty
	setup    *firstAdminSetup    // nil: no first-administrator setup (an administrator exists or the app did not ask)
	limiter  auth.RateLimiter    // the app's limit of anonymous sign-in attempts per IP; nil = none
	proxies  auth.TrustedProxies // which reverse proxies may tell the client address: behind one, attempts count per real client
}

// New builds the passkey authenticator. db stores credentials and challenges;
// origin must be exactly what the browser shows in the address bar, port included
// (https://localhost:6060 in development) — WebAuthn compares it byte for byte.
func New(db *orm.DB, ids model.IDGenerator, sessions Sessions, report securityevent.Reporter, origin string) (*Module, error) {
	if origin == "" || hostOf(origin) == "" {
		return nil, ErrOriginRequired
	}
	if sessions == nil {
		return nil, fmt.Err(ErrMsgNoSessions)
	}
	rp := server.RelyingParty{ID: hostOf(origin), Origin: origin}
	return &Module{db: db, ids: ids, sessions: sessions, report: report, rp: rp}, nil
}

func (m *Module) rpFor(ctx router.Context) server.RelyingParty {
	rp := m.rp
	if orig := ctx.GetHeader("Origin"); orig != "" && fmt.HasPrefix(orig, rp.Origin+":") {
		rp.Origin = orig
	}
	return rp
}

// hostOf strips https:// or http://, then cuts at the first : or /
// "https://app.example.com" -> "app.example.com"
// "https://localhost:6060" -> "localhost"
func hostOf(origin string) string {
	s := origin
	if fmt.HasPrefix(s, "https://") {
		s = s[8:]
	} else if fmt.HasPrefix(s, "http://") {
		s = s[7:]
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ':' || s[i] == '/' {
			return s[:i]
		}
	}
	return s
}

func (m *Module) Name() string { return name }

// Migrate creates the tables this package owns. Like authority.Migrate, it is
// deploy-time work and is not called by New.
func Migrate(conn ddl.Execer, ddlCompiler ddl.Compiler) error {
	models := []model.Model{&PasskeyCredential{}, &PasskeyChallenge{}, &PasskeyInvitation{}}
	sorted, err := ddl.TopologicalSort(models)
	if err != nil {
		return err
	}
	return ddl.New(conn, ddlCompiler).Sync(sorted...)
}

func now() time.Unix { return time.NowUnix() }

// newChallenge stores a single-use challenge for userID and returns its bytes.
func (m *Module) newChallenge(userID, purpose string) ([]byte, error) {
	b, err := rand.Bytes(challengeBytes)
	if err != nil {
		return nil, err
	}
	c := PasskeyChallenge{Id: base64.URLEncode(b), UserId: userID, Purpose: purpose, ExpiresAt: now() + challengeTTL}
	if err := m.db.Create(&c); err != nil {
		return nil, err
	}
	return b, nil
}

// consumeChallenge deletes every challenge of userID for purpose and returns
// the newest one that was still live. It reports false when none was.
func (m *Module) consumeChallenge(userID, purpose string) ([]byte, bool) {
	qb := m.db.Query(&PasskeyChallenge{}).
		Where(PasskeyChallenge_.UserId).Eq(userID).
		Where(PasskeyChallenge_.Purpose).Eq(purpose)
	var rows PasskeyChallengeList
	err := qb.ReadList(&rows)
	if err != nil {
		return nil, false
	}
	var best *PasskeyChallenge
	t := now()
	for _, c := range rows {
		m.db.Delete(c, orm.Eq(PasskeyChallenge_.Id, c.Id))
		if c.ExpiresAt > t && (best == nil || c.ExpiresAt > best.ExpiresAt) {
			best = c
		}
	}
	if best == nil {
		return nil, false
	}
	b, err := base64.URLDecode(best.Id)
	if err != nil {
		return nil, false
	}
	return b, true
}

// purgeExpiredAnonymous deletes the login challenges nobody used. Anyone may ask
// for one without a session, so the expired ones must not pile up.
func (m *Module) purgeExpiredAnonymous() {
	qb := m.db.Query(&PasskeyChallenge{}).
		Where(PasskeyChallenge_.UserId).Eq(anonymous).
		Where(PasskeyChallenge_.Purpose).Eq(purposeVerify)
	var rows PasskeyChallengeList
	err := qb.ReadList(&rows)
	if err != nil {
		return
	}
	t := now()
	for _, c := range rows {
		if c.ExpiresAt <= t {
			m.db.Delete(c, orm.Eq(PasskeyChallenge_.Id, c.Id))
		}
	}
}

// consumeAnonymousChallenge deletes the login challenge chal and reports whether
// it existed and was still live.
func (m *Module) consumeAnonymousChallenge(chal []byte) bool {
	id := base64.URLEncode(chal)
	qb := m.db.Query(&PasskeyChallenge{}).
		Where(PasskeyChallenge_.Id).Eq(id).
		Where(PasskeyChallenge_.UserId).Eq(anonymous).
		Where(PasskeyChallenge_.Purpose).Eq(purposeVerify)
	var rows PasskeyChallengeList
	err := qb.ReadList(&rows)
	if err != nil || len(rows) == 0 {
		return false
	}
	c := rows[0]
	m.db.Delete(c, orm.Eq(PasskeyChallenge_.Id, c.Id))
	return c.ExpiresAt > now()
}

func (m *Module) credentialsOf(userID string) (PasskeyCredentialList, error) {
	qb := m.db.Query(&PasskeyCredential{}).Where(PasskeyCredential_.UserId).Eq(userID)
	var list PasskeyCredentialList
	err := qb.ReadList(&list)
	return list, err
}

func (m *Module) credential(id string) (*PasskeyCredential, bool) {
	qb := m.db.Query(&PasskeyCredential{}).Where(PasskeyCredential_.Id).Eq(id)
	var rows PasskeyCredentialList
	err := qb.ReadList(&rows)
	if err != nil || len(rows) == 0 {
		return nil, false
	}
	return rows[0], true
}

// reportEvent publishes e as this mode; Report fails only for a Reporter not made with securityevent.New.
func (m *Module) reportEvent(e securityevent.Event) {
	e.Mode = name
	_ = m.report.Report(e)
}

func (m *Module) reject(ctx router.Context, status int, reason string) {
	m.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, UserID: ctx.UserID(), Reason: securityevent.Reason(reason)})
	ctx.WriteStatus(status)
}

func hashInvitationCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return base64.URLEncode(sum[:])
}

// CreateInvitation creates a single-use 10-digit invitation code for userID valid for 15 minutes.
func (m *Module) CreateInvitation(userID, createdBy string) (string, error) {
	code, err := newSetupCode()
	if err != nil {
		return "", err
	}
	inv := PasskeyInvitation{
		Id:        m.ids.NewID(),
		UserId:    userID,
		CodeHash:  hashInvitationCode(code),
		ExpiresAt: now() + invitationTTL,
		CreatedBy: createdBy,
	}
	if err := m.db.Create(&inv); err != nil {
		return "", err
	}
	m.reportEvent(securityevent.Event{Kind: securityevent.CredentialAdded, UserID: userID, Reason: "passkey invitation issued"})
	return code, nil
}

// enrollmentTarget checks whether the caller may enroll a passkey now, returning the target userID.
// Existing passkey holders need AssuranceMultiFactor; first-time enrollment requires a valid invitation code.
// When consume is true, the invitation is marked used.
func (m *Module) enrollmentTarget(ctx router.Context, code string, consume bool) (string, bool) {
	callerID := ctx.UserID()
	if callerID != "" {
		existing, err := m.credentialsOf(callerID)
		if err != nil {
			ctx.WriteStatus(500)
			return "", false
		}
		if len(existing) > 0 {
			if ctx.Assurance() != model.AssuranceMultiFactor {
				ctx.SetHeader(router.HeaderWWWAuthenticate, router.ChallengeMFARequired)
				ctx.WriteStatus(401)
				return "", false
			}
			return callerID, true
		}
	}
	if code == "" {
		if router.FromInternet(ctx) {
			ctx.WriteStatus(404)
			return "", false
		}
		ctx.WriteStatus(401)
		return "", false
	}
	ip := auth.ClientIP(ctx, m.proxies)
	if m.limiter != nil {
		if err := m.limiter.Check(ip); err != nil {
			m.reportEvent(securityevent.Event{Kind: securityevent.RateLimited, IP: ip, UserID: callerID})
			ctx.WriteStatus(401)
			return "", false
		}
	}
	qb := m.db.Query(&PasskeyInvitation{}).Where(PasskeyInvitation_.UsedAt).Eq(time.Unix(0))
	if callerID != "" {
		qb = qb.Where(PasskeyInvitation_.UserId).Eq(callerID)
	}
	var rows PasskeyInvitationList
	if err := qb.ReadList(&rows); err != nil {
		ctx.WriteStatus(500)
		return "", false
	}
	t := now()
	wantHash := []byte(hashInvitationCode(code))
	var matched *PasskeyInvitation
	var live []*PasskeyInvitation
	for _, inv := range rows {
		if inv.ExpiresAt <= t || inv.Attempts >= maxInvitationAttempts {
			continue
		}
		live = append(live, inv)
		if hmac.HMACEqual(wantHash, []byte(inv.CodeHash)) {
			matched = inv
		}
	}
	if matched == nil {
		if m.limiter != nil {
			m.limiter.Fail(ip)
		}
		for _, inv := range live {
			inv.Attempts++
			_ = m.db.Update(inv, orm.Eq(PasskeyInvitation_.Id, inv.Id))
		}
		m.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, IP: ip, UserID: callerID, Reason: "invalid passkey invitation"})
		ctx.WriteStatus(401)
		return "", false
	}
	if consume {
		matched.UsedAt = t
		if err := m.db.Update(matched, orm.Eq(PasskeyInvitation_.Id, matched.Id)); err != nil {
			ctx.WriteStatus(500)
			return "", false
		}
	}
	return matched.UserId, true
}
