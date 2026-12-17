package trustedip

import (
	"webtyp.com/auth"
	"webtyp.com/input"
	"webtyp.com/json"
	"webtyp.com/router"
	"webtyp.com/securityevent"
)

// loginFailure carries the exact HTTP answer the POST route must give for a
// rejected attempt, so Login can hold every check while the route only
// writes.
type loginFailure struct {
	status int
	body   string
}

func (f loginFailure) Error() string { return f.body }

const (
	statusNotFound    = 404
	statusUnavailable = 503
	setupDone         = `{"required":false}`
)

// Why a sign-in or a setup was refused, as written in the security event (never what the person typed).
const (
	reasonInvalidRUT    securityevent.Reason = "invalid RUT format"
	reasonUnknownRUT    securityevent.Reason = "unknown RUT"
	reasonUntrusted     securityevent.Reason = "device not trusted"
	reasonAdminRegistry securityevent.Reason = "administrators could not be read"
)

func writeFailure(ctx router.Context, err error) {
	if f, ok := err.(loginFailure); ok {
		ctx.WriteStatus(f.status)
		if f.body != "" {
			ctx.Write([]byte(f.body))
		}
		return
	}
	ctx.WriteStatus(500)
}

type Authenticator struct {
	store       auth.IdentityStore
	trusted     auth.TrustedIPStore
	sessions    auth.SessionIssuer
	report      securityevent.Reporter
	proxies     auth.TrustedProxies
	afterLogin  string
	rateLimit   auth.RateLimiter
	hasAdmin          func() (bool, error)
	createAdmin       func(code, name, ip string) error
	issueFirstPasskey func(userID string) (string, error)
}

type Option func(*Authenticator)

func WithAfterLogin(path string) Option { return func(a *Authenticator) { a.afterLogin = path } }

// WithRateLimit gates login attempts through l before any RUT/IP check —
// see auth.RateLimiter and auth.NewIPLimiter for the built-in implementation.
// A blocked attempt returns the exact same 401 body as any other rejected
// login (see Mount): this mode exists to keep an outsider from learning what
// kind of value the field even validates, so the block must not out itself
// with a different status code or message.
func WithRateLimit(l auth.RateLimiter) Option {
	return func(a *Authenticator) { a.rateLimit = l }
}

// WithFirstPasskey issues a one-time passkey invitation for the first administrator during setup.
func WithFirstPasskey(fn func(userID string) (string, error)) Option {
	return func(a *Authenticator) { a.issueFirstPasskey = fn }
}
// open ONLY while hasAdmin reports that no administrator exists (created by any mode). It solves this
// mode's chicken-and-egg — only an admin can assign devices, but nobody can
// log in until an admin exists — so the consumer does not have to carry
// bootstrap credentials in its environment.
//
// create receives the checksum-validated credential, the display name, and
// the IP the setup request came from: that IP is the device the first
// administrator will be able to log in from, so whoever performs the setup
// enables the machine they are sitting at. Composing what that means (a
// device record, a staff member, a role) is the consumer's job — this mode
// knows only that it must happen before the session is issued.
//
// From the local network GET answers 200 {"required":false} once an admin exists and 503 when the administrators
// cannot be read; a POST after that point answers 404 and reports SetupRejected. From the Internet both answer 404.
func WithFirstAdminSetup(hasAdmin func() (bool, error), create func(code, name, ip string) error) Option {
	return func(a *Authenticator) {
		a.hasAdmin = hasAdmin
		a.createAdmin = create
	}
}

// New builds the trusted-IP mode. proxies is required (not an Option): this
// mode's entire security property is "the request's real IP is on the
// allowlist" — forgetting the proxy in front of the server would make every
// request look like it came from the proxy's own IP, and trusting any sender's
// header would let a client name the IP of a staff computer.
func New(store auth.IdentityStore, trusted auth.TrustedIPStore, sessions auth.SessionIssuer, report securityevent.Reporter, proxies auth.TrustedProxies, opts ...Option) *Authenticator {
	a := &Authenticator{store: store, trusted: trusted, sessions: sessions, report: report, proxies: proxies}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

func (a *Authenticator) Name() string { return auth.ProviderTrustedIP }

// reportEvent publishes e as this mode. Report fails only for a Reporter not made with securityevent.New, and the
// one this mode receives is authority's, built in authority.New.
func (a *Authenticator) reportEvent(e securityevent.Event) {
	e.Mode = auth.ProviderTrustedIP
	_ = a.report.Report(e)
}

// Login runs EVERY check the POST route runs against body — the same bytes the
// form sends — and returns the user id. It never writes a response and never
// issues a session: the caller does.
func (a *Authenticator) Login(ctx router.Context, body []byte) (string, error) {
	ip := auth.ClientIP(ctx, a.proxies)

	// Checked before decoding the body or touching the store: a blocked IP
	// gets the exact same 401 + generic body as any other rejected login
	// (see WithRateLimit's doc comment) — never a 429 or a distinct
	// message, either of which would tell an outsider the block exists.
	if a.rateLimit != nil {
		if err := a.rateLimit.Check(ip); err != nil {
			a.reportEvent(securityevent.Event{Kind: securityevent.RateLimited, IP: ip})
			return "", loginFailure{status: 401, body: auth.ErrInvalidCredentials.Error()}
		}
	}

	data := &auth.RUTLoginData{}
	if err := json.Decode(body, data); err != nil {
		return "", loginFailure{status: 400}
	}

	normalized, err := ValidateRUT(data.Code)
	if err != nil {
		a.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, IP: ip, Reason: reasonInvalidRUT})
		if a.rateLimit != nil {
			a.rateLimit.Fail(ip)
		}
		// The SAME generic body every other rejection below uses — err
		// here is ValidateRUT's own message ("rut invalid"), which would
		// tell an outsider this field validates a checksummed ID. The
		// specific reason is for the security event above (server-side
		// only), never the response.
		return "", loginFailure{status: 401, body: auth.ErrInvalidCredentials.Error()}
	}

	identity, err := a.store.IdentityByProvider(auth.ProviderTrustedIP, normalized)
	if err != nil {
		a.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, IP: ip, Reason: reasonUnknownRUT})
		if a.rateLimit != nil {
			a.rateLimit.Fail(ip)
		}
		return "", loginFailure{status: 401, body: auth.ErrInvalidCredentials.Error()}
	}
	u, err := a.store.UserByID(identity.UserId)
	if err != nil {
		a.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, IP: ip, Reason: reasonUnknownRUT})
		if a.rateLimit != nil {
			a.rateLimit.Fail(ip)
		}
		return "", loginFailure{status: 401, body: auth.ErrInvalidCredentials.Error()}
	}
	if !a.trusted.IsTrustedIP(u.Id, ip) {
		a.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, UserID: u.Id, IP: ip, Reason: reasonUntrusted})
		if a.rateLimit != nil {
			a.rateLimit.Fail(ip)
		}
		return "", loginFailure{status: 401, body: auth.ErrInvalidCredentials.Error()}
	}

	if a.rateLimit != nil {
		a.rateLimit.Reset(ip)
	}
	return u.Id, nil
}

func (a *Authenticator) Mount(r router.Router) {
	afterLogin := a.afterLogin
	if afterLogin == "" {
		afterLogin = auth.PathAfterLogin
	}

	if a.createAdmin != nil && a.hasAdmin != nil {
		a.mountSetup(r, afterLogin)
	}

	r.Post(auth.PathLoginRUT, func(ctx router.Context) {
		if router.FromInternet(ctx) {
			ctx.WriteStatus(statusNotFound)
			return
		}
		userID, err := a.Login(ctx, ctx.Body())
		if err != nil {
			writeFailure(ctx, err)
			return
		}
		if err := a.sessions.IssueSession(ctx, userID); err != nil {
			auth.WriteIssueError(ctx, err)
			return
		}
		a.reportEvent(securityevent.Event{Kind: securityevent.LoginSucceeded, UserID: userID, IP: auth.ClientIP(ctx, a.proxies)})
		ctx.SetHeader("Location", afterLogin)
		ctx.WriteStatus(302)
	}).Public()
}

var _ auth.FormLogin = (*Authenticator)(nil)

// mountSetup serves the first-run routes described on WithFirstAdminSetup.
// Both ask the registry on EVERY request rather than caching the answer at
// mount time: the whole point is that the routes close the instant the first
// administrator exists, and a cached "still empty" would leave them open for
// the lifetime of the process.
func (a *Authenticator) mountSetup(r router.Router, afterLogin string) {
	// open reports whether setup may still run. A registry error keeps the
	// door CLOSED (see authority.HasIdentity): a database hiccup must never
	// be the reason anyone gets to claim the admin account.
	//
	// Closed-on-error is reported, never silent. From outside, all three
	// reasons look like the same 404 — that is deliberate — so without this
	// event an operator cannot tell "already set up" (expected) from "the
	// schema was never created" or "the database is down" (both broken), and
	// a fresh install just refuses to start with no explanation.
	// The error is returned, not folded into the bool, so the caller can tell
	// "an admin already exists" (a rejection worth reporting as such) from
	// "the registry could not answer" (already reported here as Unavailable —
	// reporting it a second time as a rejection would name the wrong cause).
	open := func(ip string) (bool, error) {
		exists, err := a.hasAdmin()
		if err != nil {
			a.reportEvent(securityevent.Event{Kind: securityevent.SecurityStoreFailed, IP: ip, Reason: reasonAdminRegistry})
			return false, err
		}
		return !exists, nil
	}

	r.Get(auth.PathSetup, func(ctx router.Context) {
		if router.FromInternet(ctx) {
			ctx.WriteStatus(statusNotFound)
			return
		}
		// From the local network every answer has one meaning (D76): pending, done, or the store did not answer.
		ok, err := open(auth.ClientIP(ctx, a.proxies))
		switch {
		case err != nil:
			ctx.WriteStatus(statusUnavailable)
			ctx.Write([]byte(ErrAdminsUnreadable.Error()))
		case ok:
			ctx.WriteStatus(200)
			ctx.Write([]byte(auth.SetupRequired))
		default:
			ctx.WriteStatus(200)
			ctx.Write([]byte(setupDone))
		}
	}).Public()

	r.Post(auth.PathSetup, func(ctx router.Context) {
		if router.FromInternet(ctx) {
			ctx.WriteStatus(statusNotFound)
			return
		}
		ip := auth.ClientIP(ctx, a.proxies)
		ok, err := open(ip)
		if !ok {
			if err == nil {
				a.reportEvent(securityevent.Event{Kind: securityevent.SetupRejected, IP: ip})
			}
			ctx.WriteStatus(404)
			return
		}

		data := &auth.SetupData{}
		if err := ctx.Decode(data); err != nil {
			ctx.WriteStatus(400)
			return
		}
		if data.Name == "" {
			ctx.WriteStatus(400)
			ctx.Write([]byte(auth.ErrInvalidCredentials.Error()))
			return
		}
		// The same checksum the login path runs — an administrator created
		// with a credential the login would later reject could never sign in.
		normalized, err := ValidateRUT(data.Code)
		if err != nil {
			a.reportEvent(securityevent.Event{Kind: securityevent.InputRejected, IP: ip, Reason: reasonInvalidRUT})
			ctx.WriteStatus(400)
			// Setup is the ONE place the specific reason is safe to return:
			// the person reading it is the installer typing their own
			// credential, and the route is gone for everyone after this.
			ctx.Write([]byte(err.Error()))
			return
		}

		if err := a.createAdmin(normalized, data.Name, ip); err != nil {
			ctx.WriteStatus(500)
			ctx.Write([]byte(err.Error()))
			return
		}

		identity, err := a.store.IdentityByProvider(auth.ProviderTrustedIP, normalized)
		if err != nil {
			// createAdmin returned nil but no identity exists: the consumer's
			// composition is broken, and staying silent would leave an install
			// that looks finished and can never be logged into.
			ctx.WriteStatus(500)
			ctx.Write([]byte(auth.ErrNotFound.Error()))
			return
		}
		a.reportEvent(securityevent.Event{Kind: securityevent.AdminCreated, UserID: identity.UserId, IP: ip})

		// Signing the installer in is the proof the assignment worked: if the
		// device binding were wrong, they would land on the login screen
		// instead, at the moment they can still fix it.
		if err := a.sessions.IssueSession(ctx, identity.UserId); err != nil {
			ctx.WriteStatus(500)
			return
		}
		if a.issueFirstPasskey != nil {
			code, err := a.issueFirstPasskey(identity.UserId)
			if err != nil {
				ctx.WriteStatus(500)
				return
			}
			if code != "" {
				ctx.WriteStatus(200)
				ctx.Write([]byte(`{"invitation":"` + code + `"}`))
				return
			}
		}
		ctx.SetHeader("Location", afterLogin)
		ctx.WriteStatus(302)
	}).Public()
}

var _ auth.Authenticator = (*Authenticator)(nil)

// ValidateRUT normalizes and checksum-validates a Chilean RUT with the only RUT validator of the ecosystem,
// input.NormalizeRUT, and answers auth.ErrInvalidRUT when it is not one. The login, the setup and RegisterRUT call it.
//
// Example: norm, err := trustedip.ValidateRUT("08.123.456-6") // "8123456-6", nil
func ValidateRUT(rut string) (string, error) {
	norm, err := input.NormalizeRUT(rut)
	if err != nil {
		return "", auth.ErrInvalidRUT
	}
	return norm, nil
}
