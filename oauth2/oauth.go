package oauth2

import (
	"webtyp.com/auth"
	"webtyp.com/router"
	"webtyp.com/router/backend"
	"webtyp.com/securityevent"
)

type Authenticator struct {
	store      auth.IdentityStore
	states     auth.StateStore
	sessions   auth.SessionIssuer
	report     securityevent.Reporter
	providers  []auth.OAuthProvider
	afterLogin string
	// isAllowedRedirect validates a caller-supplied ?redirect_uri= before
	// trusting it as the post-login destination. nil (default) means the
	// param is ignored entirely: afterLogin always wins, exactly the
	// behavior before this option existed. Never wire redirect_uri without
	// one — an unchecked redirect target is an open-redirect vulnerability.
	isAllowedRedirect func(string) bool
	// signUp lets a sign-in with no account create one (WithSignUp). Off by default: only a person
	// the app already has (created or invited) signs in, never any account of the provider.
	signUp bool
}

type Option func(*Authenticator)

func WithAfterLogin(path string) Option { return func(a *Authenticator) { a.afterLogin = path } }

// WithRedirectValidator lets /oauth/<provider>?redirect_uri=<url> override
// afterLogin for THIS login, once <url> passes fn — e.g. an identity
// provider (iam) serving several consumer domains under one SSO login,
// returning the browser to whichever one it came from. Ignored entirely if
// never called.
func WithRedirectValidator(fn func(string) bool) Option {
	return func(a *Authenticator) { a.isAllowedRedirect = fn }
}

// WithSignUp lets a person with no account create one by signing in with the provider. Without it
// only people the app already has sign in: an open sign-up hands a session to any account of the
// provider.
//
//	oauth2.New(store, states, sessions, report, providers, oauth2.WithSignUp())
func WithSignUp() Option { return func(a *Authenticator) { a.signUp = true } }

func New(store auth.IdentityStore, states auth.StateStore, sessions auth.SessionIssuer, report securityevent.Reporter, providers []auth.OAuthProvider, opts ...Option) *Authenticator {
	a := &Authenticator{store: store, states: states, sessions: sessions, report: report, providers: providers}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// reasonEmailTaken: the provider's e-mail already belongs to a user who did not link this provider.
const reasonEmailTaken securityevent.Reason = "e-mail of another account"

// reasonNoAccount: nobody in the app has this provider account or its verified e-mail, and sign-up is off.
const reasonNoAccount securityevent.Reason = "no account and sign-up is off"

// reasonNoVerifier: the callback arrived without the PKCE verifier cookie its flow set.
const reasonNoVerifier securityevent.Reason = "no PKCE verifier"

func (a *Authenticator) Name() string { return "oauth2" }

func (a *Authenticator) provider(name string) auth.OAuthProvider {
	for _, p := range a.providers {
		if p.Name() == name {
			return p
		}
	}
	return nil
}

// oauthRedirectCookie carries a validated redirect_uri from /oauth/<provider>
// to its callback, across the top-level navigation to the provider and back.
// SameSite=Lax (not Strict, unlike the session cookie): the callback request
// is a top-level GET navigation ARRIVING from a different site (the
// provider), which Strict would drop.
const oauthRedirectCookie = "oauth_redirect"

// oauthNonceCookie lleva el nonce del state desde /oauth/<provider> hasta su
// callback. SameSite=Lax como el cookie de redirect: el callback llega como
// navegación top-level desde el sitio del proveedor, y Strict la descartaría.
const oauthNonceCookie = "oauth_nonce"

// oauthCookieMaxAge: 300 s. Un intercambio OAuth que tarda más de cinco
// minutos ya no es un usuario, es un replay.
const oauthCookieMaxAge = 300

// bodyOAuthFailed es lo ÚNICO que el callback devuelve ante cualquier fallo.
// Distinguir "state inválido" de "el proveedor rechazó el code" le dice al
// atacante en qué paso está. La misma doctrina: un solo fallo opaco hacia el cliente.
const bodyOAuthFailed = "authentication failed"

func (a *Authenticator) Mount(r router.Router) {
	afterLogin := a.afterLogin
	if afterLogin == "" {
		afterLogin = auth.PathAfterLogin
	}

	for _, p := range a.providers {
		providerName := p.Name()

		r.Get(auth.PathOAuthStart(providerName), func(ctx router.Context) {
			cookies, ok := ctx.(backend.Cookies)
			if !ok {
				router.WriteError(ctx, backend.ErrNoCookies)
				return
			}
			state, nonce, err := a.states.CreateState(providerName)
			if err != nil {
				ctx.WriteStatus(500)
				return
			}
			verifier, challenge, err := newPKCE()
			if err != nil {
				ctx.WriteStatus(500)
				return
			}
			cookies.SetCookie(backend.Cookie{
				Name: oauthNonceCookie, Value: nonce, HttpOnly: true, Secure: true,
				SameSite: backend.SameSiteLax, MaxAge: oauthCookieMaxAge, Path: "/",
			})
			cookies.SetCookie(backend.Cookie{
				Name: oauthPKCECookie, Value: verifier, HttpOnly: true, Secure: true,
				SameSite: backend.SameSiteLax, MaxAge: oauthCookieMaxAge, Path: "/",
			})
			if a.isAllowedRedirect != nil {
				if redirectURI, ok := router.QueryReader(ctx.RawQuery()).String("redirect_uri"); ok && a.isAllowedRedirect(redirectURI) {
					cookies.SetCookie(backend.Cookie{
						Name: oauthRedirectCookie, Value: redirectURI, HttpOnly: true, Secure: true,
						SameSite: backend.SameSiteLax, MaxAge: oauthCookieMaxAge, Path: "/",
					})
				}
			}
			ctx.SetHeader("Location", p.AuthCodeURL(state, challenge))
			ctx.WriteStatus(302)
		}).Public()

		r.Get(auth.PathOAuthCallback(providerName), func(ctx router.Context) {
			cookies, ok := ctx.(backend.Cookies)
			if !ok {
				router.WriteError(ctx, backend.ErrNoCookies)
				return
			}
			query := router.QueryReader(ctx.RawQuery())
			state, _ := query.String("state")
			code, _ := query.String("code")

			var nonce string
			if c, ok := cookies.Cookie(oauthNonceCookie); ok {
				nonce = c.Value
			}
			cookies.SetCookie(backend.Cookie{
				Name: oauthNonceCookie, Value: "", HttpOnly: true, Secure: true,
				SameSite: backend.SameSiteLax, MaxAge: -1, Path: "/",
			})
			var verifier string
			if c, ok := cookies.Cookie(oauthPKCECookie); ok {
				verifier = c.Value
			}
			cookies.SetCookie(backend.Cookie{
				Name: oauthPKCECookie, Value: "", HttpOnly: true, Secure: true,
				SameSite: backend.SameSiteLax, MaxAge: -1, Path: "/",
			})

			if err := a.states.ConsumeState(state, nonce, providerName); err != nil {
				ctx.WriteStatus(401)
				ctx.Write([]byte(bodyOAuthFailed))
				return
			}
			prov := a.provider(providerName)
			if prov == nil {
				ctx.WriteStatus(500)
				return
			}
			if verifier == "" {
				_ = a.report.Report(securityevent.Event{Kind: securityevent.LoginFailed, Mode: providerName, Reason: reasonNoVerifier})
				ctx.WriteStatus(401)
				ctx.Write([]byte(bodyOAuthFailed))
				return
			}
			token, err := prov.ExchangeCode(code, verifier)
			if err != nil {
				ctx.WriteStatus(401)
				ctx.Write([]byte(bodyOAuthFailed))
				return
			}
			info, err := prov.GetUserInfo(token)
			if err != nil {
				ctx.WriteStatus(401)
				ctx.Write([]byte(bodyOAuthFailed))
				return
			}

			var u auth.User
			if identity, err := a.store.IdentityByProvider(providerName, info.ID); err == nil {
				u, err = a.store.UserByID(identity.UserId)
				if err != nil {
					ctx.WriteStatus(500)
					return
				}
			} else if existing, err := a.store.UserByEmail(info.Email); err == nil && info.EmailVerified {
				u = existing
				_ = a.store.UpsertIdentity(u.Id, providerName, info.ID, info.Email)
			} else if !a.signUp {
				// Report fails only for a Reporter not made with securityevent.New.
				_ = a.report.Report(securityevent.Event{Kind: securityevent.LoginFailed, Mode: providerName, Reason: reasonNoAccount})
				ctx.WriteStatus(401)
				ctx.Write([]byte(bodyOAuthFailed))
				return
			} else if info.EmailVerified {
				created, err := a.store.CreateUser(info.Email, info.Name, "")
				if err != nil {
					ctx.WriteStatus(500)
					return
				}
				u = created
				_ = a.store.UpsertIdentity(u.Id, providerName, info.ID, info.Email)
			} else {
				if _, err := a.store.UserByEmail(info.Email); err == nil {
					// Report fails only for a Reporter not made with securityevent.New.
					_ = a.report.Report(securityevent.Event{Kind: securityevent.LoginFailed, Mode: providerName, Reason: reasonEmailTaken})
					ctx.WriteStatus(401)
					ctx.Write([]byte(bodyOAuthFailed))
					return
				}
				created, err := a.store.CreateUser(info.Email, info.Name, "")
				if err != nil {
					ctx.WriteStatus(500)
					return
				}
				u = created
				_ = a.store.UpsertIdentity(u.Id, providerName, info.ID, info.Email)
			}

			if info.Avatar != "" {
				if err := a.store.UpdateUserAvatar(u.Id, info.Avatar); err == nil {
					u.Avatar = info.Avatar
				}
			}

			if err := a.sessions.IssueSession(ctx, u.Id); err != nil {
				auth.WriteIssueError(ctx, err)
				return
			}

			location := afterLogin
			if a.isAllowedRedirect != nil {
				if c, ok := cookies.Cookie(oauthRedirectCookie); ok && a.isAllowedRedirect(c.Value) {
					location = c.Value
					// Clear it: a one-shot cookie, not a lingering redirect target.
					cookies.SetCookie(backend.Cookie{Name: oauthRedirectCookie, Value: "", MaxAge: -1, Path: "/"})
				}
			}
			ctx.SetHeader("Location", location)
			ctx.WriteStatus(302)
		}).Public()
	}
}

var _ auth.Authenticator = (*Authenticator)(nil)
