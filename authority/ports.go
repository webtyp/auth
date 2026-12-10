package authority

import (
	"webtyp.com/crud"
	"webtyp.com/base64"
	"webtyp.com/crypto/hmac"
	"webtyp.com/crypto/rand"
	"webtyp.com/fmt"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/securityevent"
	"webtyp.com/time"
	"webtyp.com/auth"
	"webtyp.com/user"
)

// Why an OAuth state was refused, as written in the security event.
const (
	reasonStateUnknown       securityevent.Reason = "oauth state unknown or already used"
	reasonStateNonce         securityevent.Reason = "oauth state presented by another browser"
	reasonStateOtherProvider securityevent.Reason = "oauth state of another provider"
	reasonStateExpired       securityevent.Reason = "oauth state expired"
)

// oauthStateBytes: 32 bytes. El state es el token anti-CSRF del intercambio
// OAuth2 — su único trabajo es ser impredecible.
const oauthStateBytes = 32

var (
	_ auth.IdentityStore    = (*Module)(nil)
	_ auth.StateStore       = (*Module)(nil)
	_ auth.SessionRepo      = (*Module)(nil)
	_ auth.SessionIssuer    = (*Module)(nil)
	_ auth.StepUpIssuer     = (*Module)(nil)
	_ auth.PrincipalReader  = (*Module)(nil)
	_ auth.SubjectStore     = (*Module)(nil)
	_ auth.ProviderRegistry = (*Module)(nil)
)

func (m *Module) UserByID(id string) (auth.User, error) { return getUser(m.db, m.ucache, id) }
func (m *Module) UserByEmail(email string) (auth.User, error) {
	return getUserByEmail(m.db, m.ucache, email)
}

// ListUsers returns every user of the app, with or without e-mail — what a
// screen that picks a person (e.g. "give this role to…") lists.
// Example: users, err := authMod.ListUsers()
func (m *Module) ListUsers() ([]auth.User, error) { return listUsers(m.db, "", "", crud.MaxPage) }

func (m *Module) CreateUser(email, name, phone string) (auth.User, error) {
	return createUser(m.db, m.ids, email, name, phone)
}
func (m *Module) IdentityByProvider(provider, providerID string) (auth.Identity, error) {
	return getIdentityByProvider(m.db, provider, providerID)
}
func (m *Module) IdentityFor(userID, provider string) (auth.Identity, error) {
	return getIdentityByUserAndProvider(m.db, userID, provider)
}
func (m *Module) UpsertIdentity(userID, provider, providerID, email string) error {
	return upsertIdentity(m.db, m.ids, userID, provider, providerID, email)
}
func (m *Module) UpdateUserAvatar(userID, avatar string) error {
	return updateUserAvatar(m.db, m.ucache, userID, avatar)
}

func (m *Module) CreateState(provider string) (string, string, error) {
	state, err := rand.SecretN(oauthStateBytes)
	if err != nil {
		return "", "", err
	}
	nonce, err := rand.SecretN(oauthStateBytes)
	if err != nil {
		return "", "", err
	}
	nonceHash := base64.URLEncode(hmac.HMACSHA256([]byte(state), []byte(nonce)))
	now := time.NowUnix()
	s := &OAuthState{
		State:     state,
		NonceHash: nonceHash,
		Provider:  provider,
		ExpiresAt: now + 600,
		CreatedAt: now,
	}
	if err := m.db.Create(s); err != nil {
		return "", "", err
	}
	return state, nonce, nil
}

func (m *Module) ConsumeState(state, nonce, provider string) error {
	return consumeState(m.db, m, state, nonce, provider)
}

// PurgeExpiredOAuthStates is maintenance, not part of any port — call it
// periodically from a cron-like task in the consuming app.
func (m *Module) PurgeExpiredOAuthStates() error {
	qb := m.db.Query(&OAuthState{}).Where(OAuthState_.ExpiresAt).Lt(time.NowUnix())
	var states OAuthStateList
	_ = qb.ReadList(&states)
	for _, s := range states {
		m.db.Delete(s, orm.Eq(OAuthState_.State, s.State))
	}
	return nil
}

func (m *Module) IssueSession(ctx router.Context, userID string) error {
	return m.strategy.Issue(ctx, userID)
}

func (m *Module) GetOrCreateSubject(id user.SubjectID, email, name, avatar string) (user.Subject, error) {
	if string(id) == "" {
		return user.Subject{}, fmt.Err("subject", "id", "is", "required")
	}
	if u, err := m.GetUser(string(id)); err == nil {
		if avatar != "" && u.Avatar != avatar {
			_ = updateUserAvatar(m.db, m.ucache, u.Id, avatar)
			u.Avatar = avatar
		}
		return user.Subject{ID: id, Email: u.Email, Name: u.Name, Avatar: u.Avatar}, nil
	}
	if email != "" {
		if u, err := getUserByEmail(m.db, m.ucache, email); err == nil {
			if avatar != "" && u.Avatar != avatar {
				_ = updateUserAvatar(m.db, m.ucache, u.Id, avatar)
				u.Avatar = avatar
			}
			return user.Subject{ID: user.SubjectID(u.Id), Email: u.Email, Name: u.Name, Avatar: u.Avatar}, nil
		}
	}
	now := time.NowUnix()
	newUser := User{
		Id:        string(id),
		Email:     email,
		Name:      name,
		Avatar:    avatar,
		Status:    auth.StatusActive,
		CreatedAt: now,
	}
	if err := m.db.Create(&newUser); err != nil {
		if isUniqueViolation(err) {
			if u, err2 := m.GetUser(string(id)); err2 == nil {
				return user.Subject{ID: user.SubjectID(u.Id), Email: u.Email, Name: u.Name, Avatar: u.Avatar}, nil
			}
			if email != "" {
				if u, err2 := getUserByEmail(m.db, m.ucache, email); err2 == nil {
					return user.Subject{ID: user.SubjectID(u.Id), Email: u.Email, Name: u.Name, Avatar: u.Avatar}, nil
				}
			}
		}
		return user.Subject{}, err
	}
	return user.Subject{ID: id, Email: email, Name: name, Avatar: avatar}, nil
}

func consumeState(db *orm.DB, m *Module, state, nonce, provider string) error {
	qb := db.Query(&OAuthState{}).Where(OAuthState_.State).Eq(state)
	var results OAuthStateList
	err := qb.ReadList(&results)
	if err != nil {
		return err
	}
	if len(results) == 0 {
		m.reportEvent(securityevent.Event{Kind: securityevent.TokenReused, Mode: provider, Reason: reasonStateUnknown})
		return auth.ErrInvalidOAuthState
	}
	stateObj := results[0]

	// 2. Delete immediately (single-use)
	if err := db.Delete(stateObj, orm.Eq(OAuthState_.State, stateObj.State)); err != nil {
		return err
	}

	// 3. Compare provider
	if stateObj.Provider != provider {
		m.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, Mode: provider, Reason: reasonStateOtherProvider})
		return auth.ErrInvalidOAuthState
	}

	// 4. Compare nonce in constant time
	computedHash := base64.URLEncode(hmac.HMACSHA256([]byte(state), []byte(nonce)))
	if !hmac.HMACEqual([]byte(stateObj.NonceHash), []byte(computedHash)) {
		m.reportEvent(securityevent.Event{Kind: securityevent.TokenReused, Mode: provider, Reason: reasonStateNonce})
		return auth.ErrInvalidOAuthState
	}

	// 5. Check expiry
	if stateObj.ExpiresAt < time.NowUnix() {
		m.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, Mode: provider, Reason: reasonStateExpired})
		return auth.ErrInvalidOAuthState
	}

	return nil
}
