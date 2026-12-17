package authority

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"

	"webtyp.com/crypto/rand"
	"webtyp.com/fmt"
	"webtyp.com/model"
	"webtyp.com/time"

	"webtyp.com/auth"
	"webtyp.com/orm"
	"webtyp.com/securityevent"
)

// reasonInactive: a session was asked for a user who is not active (suspended).
const reasonInactive securityevent.Reason = "inactive account"

// sessionKey is what the session table (and the cache) keeps for a session id: its SHA-256 in hex. The cookie
// carries the id; whoever reads the table — a backup, a dump — finds no session they can use (SECURITY M1).
func sessionKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// cacheTTL is how long a cached session or user is trusted before it is read again: with several instances, a
// session deleted or a user suspended in one is seen by the others within this time.
const cacheTTL = time.Minute

// sessionIDBytes: 32 bytes = 256 bits de entropía para el id de sesión. Un id
// de sesión NO es una clave primaria más: es la credencial que viaja en el
// cookie, así que se genera con el CSPRNG y no con el generador de ids
// correlativos del módulo — ese produce timestamps enumerables.
const sessionIDBytes = 32

// maxCacheSessions acota el caché de sesiones igual que maxCacheUsers acota
// el de usuarios: un isolate de larga vida no puede crecer sin techo. El
// desalojo FIFO sólo cuesta una lectura de base en el próximo GetSession —
// el caché es de lectura-a-través, no la fuente de verdad.
const maxCacheSessions = 1000

type sessionItem struct {
	key string
	val auth.Session
	at  time.Unix // when it entered the cache; older than cacheTTL → read the table again
}

type sessionCache struct {
	mu    sync.RWMutex
	items []sessionItem
}

func newSessionCache() *sessionCache {
	return &sessionCache{
		items: make([]sessionItem, 0, maxCacheSessions),
	}
}

func (c *sessionCache) set(id string, s auth.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.NowUnix()
	for i, item := range c.items {
		if item.key == id {
			c.items[i].val = s
			c.items[i].at = now
			return
		}
	}
	if len(c.items) >= maxCacheSessions {
		c.items = c.items[1:]
	}
	c.items = append(c.items, sessionItem{key: id, val: s, at: now})
}

func (c *sessionCache) get(id string) (auth.Session, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.NowUnix()
	for _, item := range c.items {
		if item.key == id {
			if now-item.at >= cacheTTL {
				return auth.Session{}, false
			}
			return item.val, true
		}
	}
	return auth.Session{}, false
}

func (c *sessionCache) delete(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, item := range c.items {
		if item.key == id {
			c.items = append(c.items[:i], c.items[i+1:]...)
			return
		}
	}
}

// slideWriteThreshold is the smallest idle extension worth a write: a burst of
// requests moves the expiry once a minute, not once per request.
const slideWriteThreshold = time.Minute

// RotateSession atomically deletes the old session and creates a new one
// with the same userID and policy, updated IP/UserAgent, and a fresh lifetime.
// Prevents session fixation attacks when called post-login.
func (m *Module) RotateSession(oldID, ip, userAgent string) (auth.Session, error) {
	oldSess, err := m.GetSession(oldID)
	if err != nil {
		return auth.Session{}, err
	}

	err = m.DeleteSession(oldID)
	if err != nil {
		return auth.Session{}, err
	}

	return m.CreateSession(oldSess.UserId, ip, userAgent, auth.SessionPolicy{
		Absolute:  oldSess.AbsoluteAt - oldSess.CreatedAt,
		Idle:      oldSess.IdleSeconds,
		Assurance: model.Assurance(oldSess.Assurance),
	})
}

// CreateSession is the one place a session is born, for every mode: a user who is not active gets none
// (auth.ErrSuspended), so no mode has to remember to check.
func (m *Module) CreateSession(userID, ip, userAgent string, p auth.SessionPolicy) (auth.Session, error) {
	if p.Absolute <= 0 {
		return auth.Session{}, fmt.Err(auth.ErrMsgPolicyAbsolute)
	}
	u, err := m.GetUser(userID)
	if err != nil {
		return auth.Session{}, err
	}
	if u.Status != auth.StatusActive {
		m.reportEvent(securityevent.Event{Kind: securityevent.LoginFailed, UserID: userID, IP: ip, Reason: reasonInactive})
		return auth.Session{}, auth.ErrSuspended
	}

	id, err := rand.SecretN(sessionIDBytes)
	if err != nil {
		return auth.Session{}, err
	}

	now := time.NowUnix()
	absoluteAt := now + p.Absolute
	expiresAt := absoluteAt
	if p.Idle > 0 {
		expiresAt = min(now+p.Idle, absoluteAt)
	}
	sess := Session{
		Id:          sessionKey(id),
		UserId:      userID,
		ExpiresAt:   expiresAt,
		Ip:          ip,
		UserAgent:   userAgent,
		CreatedAt:   now,
		AbsoluteAt:  absoluteAt,
		IdleSeconds: p.Idle,
		Assurance:   int64(p.Assurance),
	}

	if err := m.db.Create(&sess); err != nil {
		return auth.Session{}, err
	}
	m.cache.set(sess.Id, auth.Session(sess))
	contract := auth.Session(sess)
	contract.Id = id // the caller (the cookie) gets the id; the table and the cache keep only its key
	return contract, nil
}

// GetSession applies the row's own policy: a session past its sliding expiry
// OR its absolute cap is deleted and reported as expired; otherwise the idle
// window slides forward, never beyond the cap.
func (m *Module) GetSession(id string) (auth.Session, error) {
	key := sessionKey(id)
	s, ok := m.cache.get(key)
	if !ok {
		qb := m.db.Query(&Session{}).Where(Session_.Id).Eq(key)
		var results SessionList
		err := qb.ReadList(&results)
		if err != nil {
			return auth.Session{}, err
		}
		if len(results) == 0 {
			return auth.Session{}, auth.ErrNotFound
		}
		s = auth.Session(*results[0])
	}

	now := time.NowUnix()
	if now >= s.ExpiresAt || now >= s.AbsoluteAt {
		m.DeleteSession(id)
		return auth.Session{}, auth.ErrSessionExpired
	}

	m.slideSession(&s, now) // s.Id is the key here: the row it updates
	m.cache.set(key, s)
	s.Id = id
	return s, nil
}

// slideSession moves s.ExpiresAt to min(now+IdleSeconds, AbsoluteAt) when the
// row has an idle window and the move is at least slideWriteThreshold seconds.
func (m *Module) slideSession(s *auth.Session, now time.Unix) {
	if s.IdleSeconds <= 0 {
		return
	}
	newExpiry := min(now+s.IdleSeconds, s.AbsoluteAt)
	if newExpiry-s.ExpiresAt < slideWriteThreshold {
		return
	}
	s.ExpiresAt = newExpiry
	row := Session(*s)
	if err := m.db.Update(&row, orm.Eq(Session_.Id, s.Id)); err != nil && m.log != nil {
		// The session stays valid — failing the request over a bookkeeping
		// write would log the user out on a transient storage error. But the
		// slide did not reach the row, so a later isolate will read the older
		// expiry: say so instead of diverging in silence.
		m.log("authority: session slide not persisted:", err)
	}
}

func (m *Module) DeleteSession(id string) error {
	key := sessionKey(id)
	m.cache.delete(key)
	qb := m.db.Query(&Session{}).Where(Session_.Id).Eq(key)
	var results SessionList
	err := qb.ReadList(&results)
	if err == nil && len(results) > 0 {
		return m.db.Delete(results[0], orm.Eq(Session_.Id, results[0].Id))
	}
	return err
}

// RevokeStepUp deletes all multi-factor (step-up) sessions of userID.
func (m *Module) RevokeStepUp(userID string) error {
	qb := m.db.Query(&Session{}).
		Where(Session_.UserId).Eq(userID).
		Where(Session_.Assurance).Eq(int64(model.AssuranceMultiFactor))
	var results SessionList
	if err := qb.ReadList(&results); err != nil {
		return err
	}
	for _, r := range results {
		m.cache.delete(r.Id)
		if err := m.db.Delete(r, orm.Eq(Session_.Id, r.Id)); err != nil {
			return err
		}
	}
	return nil
}

func (m *Module) PurgeExpiredSessions() error {
	now := time.NowUnix()

	m.cache.mu.Lock()
	var active []sessionItem
	for _, item := range m.cache.items {
		if item.val.ExpiresAt >= now {
			active = append(active, item)
		}
	}
	m.cache.items = active
	m.cache.mu.Unlock()

	qb := m.db.Query(&Session{}).Where(Session_.ExpiresAt).Lt(now)
	var sessions SessionList
	_ = qb.ReadList(&sessions)
	for _, s := range sessions {
		m.db.Delete(s, orm.Eq(Session_.Id, s.Id))
	}

	return nil
}
