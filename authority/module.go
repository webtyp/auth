package authority

import (
	"webtyp.com/auth"
	"webtyp.com/auth/session/cookie"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/securityevent"
	"webtyp.com/time"
)

// StepUpCookieName names the default step-up session cookie; the browser sees
// "__Host-stepup" because the cookie is host-only.
const StepUpCookieName = "stepup"

// Module is the user/auth/rbac handle. All backend operations are methods on
// this type. Created exclusively via New().
type Module struct {
	db       *orm.DB
	users    *orm.Store // users table through crud (no tenant: users are global)
	cache    *sessionCache
	ucache   *userCache
	config   auth.Config
	log      func(...any)
	ids      model.IDGenerator
	reporter securityevent.Reporter

	strategy       auth.SessionStrategy
	stepUp         auth.SessionStrategy // sessions proven by a second factor
	authenticators []auth.Authenticator

	dev devAutologin // every hook nil outside -tags dev or without DEV_AUTOLOGIN
}

// devAutologin holds the DEV_AUTOLOGIN hooks (devlogin.go); devlogin_off.go
// leaves them all nil, so production never reaches them.
type devAutologin struct {
	open    func(router.Context) string       // replays the credential of the request's host, issuing both sessions; "" = none
	upgrade func(router.Context, string) bool // adds the second-factor session to a one-factor one on an autologin host
	pause   func(router.Context)              // sign-out: that host shows the normal login until restart
	mount   func(router.Router)               // mounts auth.PathDevAutologinTabs
}

// New conecta la estrategia de sesion por defecto (una cookie opaca sobre la
// tabla de sesiones de este Module) y devuelve el modulo listo para usar.
//
// A proposito NO consulta la base. El esquema lo aplica Migrate, una vez en
// tiempo de despliegue, y el cache de sesiones es de lectura-a-traves:
// GetSession resuelve un fallo consultando esa sesion por id. Precalentarlo
// costaria un escaneo completo de la tabla en cada arranque de isolate, que en
// un Worker se paga muchas veces y no se amortiza nunca.
func New(db *orm.DB, cfg auth.Config) (*Module, error) {
	if cfg.IDs == nil {
		return nil, ErrNoIDs
	}
	if err := cfg.Proxies.Validate(); err != nil {
		return nil, err
	}
	report, err := securityevent.New(cfg.Events)
	if err != nil {
		return nil, err
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "session"
	}
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = time.Day
	}
	if cfg.SecondFactorIdle == 0 {
		cfg.SecondFactorIdle = 15 * time.Minute
	}
	if cfg.SecondFactorMax == 0 {
		cfg.SecondFactorMax = 2 * time.Hour
	}

	m := &Module{
		db:       db,
		users:    orm.GlobalStore(db, cfg.IDs),
		cache:    newSessionCache(),
		ucache:   newUserCache(),
		config:   cfg,
		ids:      cfg.IDs,
		reporter: report,
	}
	strategy, err := cookie.New(m, cookie.Options{
		Name: cfg.CookieName,
		Policy: auth.SessionPolicy{
			Absolute:  cfg.TokenTTL,
			Idle:      cfg.IdleTTL,
			Assurance: model.AssuranceSingleFactor,
		},
		Proxies:    cfg.Proxies,
	})
	if err != nil {
		return nil, err
	}
	m.strategy = strategy
	m.dev = newDevAutologin(m)

	stepUp, err := cookie.New(m, cookie.Options{
		Name: StepUpCookieName,
		Policy: auth.SessionPolicy{
			Absolute:  cfg.SecondFactorMax,
			Idle:      cfg.SecondFactorIdle,
			Assurance: model.AssuranceMultiFactor,
		},
		Proxies:    cfg.Proxies,
	})
	if err != nil {
		return nil, err
	}
	m.stepUp = stepUp

	return m, nil
}

// SetStrategy overrides how sessions are carried. Call before mounting. A nil
// argument is ignored — the default set by New is already production-ready;
// this exists to opt into a custom strategy, never to unset it.
func (m *Module) SetStrategy(s auth.SessionStrategy) {
	if s != nil {
		m.strategy = s
	}
}

// SetStepUpStrategy overrides the default step-up session.
// Call before mounting; a nil argument is ignored, like SetStrategy.
func (m *Module) SetStepUpStrategy(s auth.SessionStrategy) {
	if s != nil {
		m.stepUp = s
	}
}

// IssueStepUpSession starts a session proven by a second factor.
func (m *Module) IssueStepUpSession(ctx router.Context, userID string) error {
	return m.stepUp.Issue(ctx, userID)
}

// Enable registers the authentication modes this app supports — 1 or N.
// authority never constructs a mode itself: the consumer builds each one
// (injecting whichever ports of m it needs) and hands it here.
func (m *Module) Enable(auths ...auth.Authenticator) {
	m.authenticators = append(m.authenticators, auths...)
}

// SetLog configures optional logging. Call immediately after New(). Default: no-op.
func (m *Module) SetLog(fn func(...any)) { m.log = fn }

// reportEvent publishes a security event; one that cannot be published is written to the log, never dropped.
func (m *Module) reportEvent(e securityevent.Event) {
	if err := m.reporter.Report(e); err != nil && m.log != nil {
		m.log(err)
	}
}

// Ports are the pieces this module gives every sign-in mode; the composition root adds MakeAdmin, HasAdmin and Built.
//
//	ports := users.Ports()
func (m *Module) Ports() auth.Ports {
	return auth.Ports{
		Identities: m,
		Registry:   m,
		Sessions:   m,
		StepUp:     m,
		Principal:  m,
		Report:     m.reporter,
		DB:         m.db,
		IDs:        m.ids,
		Proxies:    m.config.Proxies,
		Log:        m.log,
	}
}

// SuspendUser sets Status = auth.StatusSuspended and ends every session of the user: they stop working at once
// (other instances within cacheTTL) and no mode issues them a new session until ReactivateUser.
func (m *Module) SuspendUser(id string) error {
	if err := suspendUser(m.db, m.ucache, id); err != nil {
		return err
	}
	return m.PurgeSessionsByUser(id)
}

// ReactivateUser sets Status = auth.StatusActive. Evicts user from cache.
func (m *Module) ReactivateUser(id string) error { return reactivateUser(m.db, m.ucache, id) }

// PurgeSessionsByUser deletes all sessions belonging to userID from cache and DB.
func (m *Module) PurgeSessionsByUser(userID string) error {
	qb := m.db.Query(&Session{}).Where(Session_.UserId).Eq(userID)
	var sessions SessionList
	err := qb.ReadList(&sessions)
	if err != nil {
		return err
	}
	for _, s := range sessions {
		m.cache.delete(s.Id)
		if err := m.db.Delete(s, orm.Eq(Session_.Id, s.Id)); err != nil {
			return err
		}
	}
	return nil
}
