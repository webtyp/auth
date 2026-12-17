package passkey

import (
	"webtyp.com/auth"
	"webtyp.com/base64"
	"webtyp.com/json"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/securityevent"
	"webtyp.com/webauthn/server"
)

var _ auth.Authenticator = (*Module)(nil)

// Mount registers the passkey routes.
func (m *Module) Mount(r router.Router) {
	r.Post(PathRegisterOptions, m.registerOptions).Public()
	r.Post(PathRegister, m.register).Public()
	r.Post(PathVerifyOptions, m.verifyOptions).Public()
	r.Post(PathVerify, m.verify).Public()
	r.Get(PathList, m.list).Authenticated().RequiresMFA()
	r.Post(PathDelete, m.remove).Authenticated().RequiresMFA()
	r.Post(PathInvite, m.invite).Authenticated().RequiresMFA()
	r.Post(PathRevoke, m.revokeUser).Authenticated().RequiresMFA()
	if m.setup != nil {
		m.mountSetup(r)
	}
}

func invitationCodeFrom(ctx router.Context) string {
	if code := ctx.GetHeader(HeaderInvitation); code != "" {
		return code
	}
	var req invitationCodeReq
	if len(ctx.Body()) > 0 {
		_ = json.Decode(string(ctx.Body()), &req)
	}
	return req.Code
}

func (m *Module) registerOptions(ctx router.Context) {
	userID, ok := m.enrollmentTarget(ctx, invitationCodeFrom(ctx), false)
	if !ok {
		return
	}
	existing, err := m.credentialsOf(userID)
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	challenge, err := m.newChallenge(userID, purposeRegister)
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	ids := make([]string, len(existing))
	for i, c := range existing {
		ids[i] = c.Id
	}
	ctx.Encode(&RegisterOptions{
		Challenge:          base64.URLEncode(challenge),
		RPID:               m.rp.ID,
		UserID:             base64.URLEncode([]byte(userID)),
		UserName:           userID,
		ExcludeCredentials: ids,
	})
}

func (m *Module) register(ctx router.Context) {
	userID, ok := m.enrollmentTarget(ctx, ctx.GetHeader(HeaderInvitation), false)
	if !ok {
		return
	}
	challenge, ok := m.consumeChallenge(userID, purposeRegister)
	if !ok {
		m.reject(ctx, 401, reasonChallenge)
		return
	}
	reg, err := m.rpFor(ctx).VerifyRegistration(string(ctx.Body()), challenge)
	if err != nil {
		m.reject(ctx, 401, err.Error())
		return
	}
	if _, ok := m.enrollmentTarget(ctx, ctx.GetHeader(HeaderInvitation), true); !ok {
		return
	}
	t := now()
	cred := PasskeyCredential{
		Id:        base64.URLEncode(reg.CredentialID),
		UserId:    userID,
		PublicKey: base64.URLEncode(reg.PublicKey),
		SignCount: int64(reg.SignCount),
		CreatedAt: t,
	}
	if err := m.db.Create(&cred); err != nil {
		ctx.WriteStatus(500)
		return
	}
	m.reportEvent(securityevent.Event{Kind: securityevent.CredentialAdded, UserID: userID})
	ctx.WriteStatus(204)
}

func (m *Module) verifyOptions(ctx router.Context) {
	userID := ctx.UserID()
	if userID == "" {
		ip := auth.ClientIP(ctx, m.proxies)
		if m.limiter != nil {
			if err := m.limiter.Check(ip); err != nil {
				m.reportEvent(securityevent.Event{Kind: securityevent.RateLimited, IP: ip})
				ctx.WriteStatus(401)
				return
			}
		}
		m.purgeExpiredAnonymous()
		challenge, err := m.newChallenge(anonymous, purposeVerify)
		if err != nil {
			ctx.WriteStatus(500)
			return
		}
		ctx.Encode(&VerifyOptions{
			Challenge: base64.URLEncode(challenge),
			RPID:      m.rp.ID,
		})
		return
	}

	existing, err := m.credentialsOf(userID)
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	if len(existing) == 0 {
		ctx.WriteStatus(404)
		return
	}
	challenge, err := m.newChallenge(userID, purposeVerify)
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	ids := make([]string, len(existing))
	for i, c := range existing {
		ids[i] = c.Id
	}
	ctx.Encode(&VerifyOptions{
		Challenge:        base64.URLEncode(challenge),
		RPID:             m.rp.ID,
		AllowCredentials: ids,
	})
}

func (m *Module) verify(ctx router.Context) {
	userID := ctx.UserID()
	raw := string(ctx.Body())
	if userID == "" {
		ip := auth.ClientIP(ctx, m.proxies)
		if m.limiter != nil {
			if err := m.limiter.Check(ip); err != nil {
				m.reportEvent(securityevent.Event{Kind: securityevent.RateLimited, IP: ip})
				ctx.WriteStatus(401)
				return
			}
			m.limiter.Fail(ip) // counted now; a verified passkey resets it below
		}
		rawID, err := server.UnverifiedCredentialID(raw)
		if err != nil {
			m.reject(ctx, 401, err.Error())
			return
		}
		cred, found := m.credential(base64.URLEncode(rawID))
		if !found {
			m.reject(ctx, 401, reasonForeignCredential)
			return
		}
		chal, err := server.UnverifiedChallenge(raw)
		if err != nil {
			m.reject(ctx, 401, reasonChallenge)
			return
		}
		if !m.consumeAnonymousChallenge(chal) {
			m.reject(ctx, 401, reasonChallenge)
			return
		}
		m.completeVerify(ctx, cred, chal, raw)
		return
	}

	rawID, err := server.UnverifiedCredentialID(raw)
	if err != nil {
		m.reject(ctx, 401, err.Error())
		return
	}
	cred, found := m.credential(base64.URLEncode(rawID))
	if !found || cred.UserId != userID {
		m.reject(ctx, 403, reasonForeignCredential)
		return
	}
	challenge, ok := m.consumeChallenge(userID, purposeVerify)
	if !ok {
		m.reject(ctx, 401, reasonChallenge)
		return
	}
	m.completeVerify(ctx, cred, challenge, raw)
}

func (m *Module) completeVerify(ctx router.Context, cred *PasskeyCredential, challenge []byte, raw string) {
	pub, err := base64.URLDecode(cred.PublicKey)
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	rawID, _ := server.UnverifiedCredentialID(raw)
	count, err := m.rpFor(ctx).VerifyAssertion(raw, challenge, server.StoredCredential{
		ID: rawID, PublicKey: pub, SignCount: uint32(cred.SignCount),
	})
	if err != nil {
		m.reject(ctx, 401, err.Error())
		return
	}
	cred.SignCount = int64(count)
	cred.LastUsedAt = now()
	if err := m.db.Update(cred, orm.Eq(PasskeyCredential_.Id, cred.Id)); err != nil {
		ctx.WriteStatus(500)
		return
	}
	if ctx.UserID() == "" {
		if err := m.sessions.IssueSession(ctx, cred.UserId); err != nil {
			auth.WriteIssueError(ctx, err)
			return
		}
	}
	if err := m.sessions.IssueStepUpSession(ctx, cred.UserId); err != nil {
		auth.WriteIssueError(ctx, err)
		return
	}
	if m.limiter != nil {
		m.limiter.Reset(auth.ClientIP(ctx, m.proxies))
	}
	m.reportEvent(securityevent.Event{Kind: securityevent.LoginSucceeded, UserID: cred.UserId})
	ctx.WriteStatus(204)
}

func (m *Module) list(ctx router.Context) {
	rows, err := m.credentialsOf(ctx.UserID())
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	ctx.Encode(&credentialList{items: rows})
}

// remove deletes one of the caller's credentials; the body is its id.
func (m *Module) remove(ctx router.Context) {
	userID := ctx.UserID()
	cred, found := m.credential(string(ctx.Body()))
	if !found || cred.UserId != userID {
		ctx.WriteStatus(404)
		return
	}
	if err := m.db.Delete(cred, orm.Eq(PasskeyCredential_.Id, cred.Id)); err != nil {
		ctx.WriteStatus(500)
		return
	}
	_ = m.sessions.RevokeStepUp(userID)
	m.reportEvent(securityevent.Event{Kind: securityevent.CredentialRemoved, UserID: userID})
	ctx.WriteStatus(204)
}

func (m *Module) invite(ctx router.Context) {
	var req userIDReq
	if err := json.Decode(string(ctx.Body()), &req); err != nil || req.UserID == "" {
		ctx.WriteStatus(400)
		return
	}
	code, err := m.CreateInvitation(req.UserID, ctx.UserID())
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	ctx.WriteStatus(200)
	ctx.Write([]byte(`{"code":"` + code + `"}`))
}

func (m *Module) revokeUser(ctx router.Context) {
	var req userIDReq
	if err := json.Decode(string(ctx.Body()), &req); err != nil || req.UserID == "" {
		ctx.WriteStatus(400)
		return
	}
	rows, err := m.credentialsOf(req.UserID)
	if err != nil {
		ctx.WriteStatus(500)
		return
	}
	for _, cred := range rows {
		if err := m.db.Delete(cred, orm.Eq(PasskeyCredential_.Id, cred.Id)); err != nil {
			ctx.WriteStatus(500)
			return
		}
	}
	if err := m.sessions.RevokeStepUp(req.UserID); err != nil {
		ctx.WriteStatus(500)
		return
	}
	m.reportEvent(securityevent.Event{Kind: securityevent.CredentialRemoved, UserID: req.UserID})
	ctx.WriteStatus(204)
}
