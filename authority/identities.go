package authority

import (
	"webtyp.com/time"

	"webtyp.com/auth"
	"webtyp.com/model"
	"webtyp.com/orm"
)

func createIdentity(db *orm.DB, ids model.IDGenerator, userID, provider, providerID, email string) error {
	// Verify user exists to enforce relationship before insert
	qb := db.Query(&User{}).Where(User_.Id).Eq(userID)
	var users UserList
	errRead := qb.ReadList(&users)
	if errRead != nil || len(users) == 0 {
		return auth.ErrNotFound
	}

	id := ids.NewID()
	now := time.NowUnix()

	i := &Identity{
		Id:         id,
		UserId:     userID,
		Provider:   provider,
		ProviderId: providerID,
		Email:      email,
		CreatedAt:  now,
	}

	if err := db.Create(i); err != nil {
		if isUniqueViolation(err) {
			return err
		}
		return err
	}
	return nil
}

func getIdentityByProvider(db *orm.DB, provider, providerID string) (auth.Identity, error) {
	qb := db.Query(&Identity{}).
		Where(Identity_.Provider).Eq(provider).
		Where(Identity_.ProviderId).Eq(providerID)

	var results IdentityList
	err := qb.ReadList(&results)
	if err != nil {
		return auth.Identity{}, err
	}
	if len(results) == 0 {
		return auth.Identity{}, auth.ErrNotFound
	}
	return auth.Identity(*results[0]), nil
}

// HasIdentity implements auth.ProviderRegistry: it answers whether provider
// has ANY identity yet, which is how a first-run setup knows the install is
// still empty. A read error is NOT reported as "empty": that would swing the
// setup route open on a database hiccup, so the error surfaces and the caller
// keeps the route closed.
func (m *Module) HasIdentity(provider string) (bool, error) {
	qb := m.db.Query(&Identity{}).Where(Identity_.Provider).Eq(provider)
	var results IdentityList
	err := qb.ReadList(&results)
	if err != nil {
		return false, err
	}
	return len(results) > 0, nil
}

func getIdentityByUserAndProvider(db *orm.DB, userID, provider string) (auth.Identity, error) {
	qb := db.Query(&Identity{}).
		Where(Identity_.UserId).Eq(userID).
		Where(Identity_.Provider).Eq(provider)

	var results IdentityList
	err := qb.ReadList(&results)
	if err != nil {
		return auth.Identity{}, err
	}
	if len(results) == 0 {
		return auth.Identity{}, auth.ErrNotFound
	}
	return auth.Identity(*results[0]), nil
}

func (m *Module) GetUserIdentities(userID string) ([]auth.Identity, error) {
	qb := m.db.Query(&Identity{}).Where(Identity_.UserId).Eq(userID)
	var results IdentityList
	err := qb.ReadList(&results)
	if err != nil {
		return nil, err
	}

	var identities []auth.Identity
	for _, i := range results {
		identities = append(identities, auth.Identity(*i))
	}
	return identities, nil
}

func upsertIdentity(db *orm.DB, ids model.IDGenerator, userID, provider, providerID, email string) error {
	qb := db.Query(&Identity{}).
		Where(Identity_.UserId).Eq(userID).
		Where(Identity_.Provider).Eq(provider)

	var results IdentityList
	err := qb.ReadList(&results)
	if err == nil && len(results) > 0 {
		i := results[0]
		i.ProviderId = providerID
		i.Email = email
		return db.Update(i, orm.Eq(Identity_.Id, i.Id))
	} else if len(results) == 0 {
		return createIdentity(db, ids, userID, provider, providerID, email)
	} else {
		return err
	}
}

// DeleteIdentity removes userID's identity of provider, even when it is the only one (a mode that owns the credential
// decides). auth.ErrNotFound when there is none.
func (m *Module) DeleteIdentity(userID, provider string) error {
	qb := m.db.Query(&Identity{}).Where(Identity_.UserId).Eq(userID).Where(Identity_.Provider).Eq(provider)
	var results IdentityList
	err := qb.ReadList(&results)
	if err != nil {
		return err
	}
	if len(results) == 0 {
		return auth.ErrNotFound
	}
	for _, id := range results {
		if err := m.db.Delete(id, orm.Eq(Identity_.Id, id.Id)); err != nil {
			return err
		}
	}
	return nil
}

func (m *Module) UnlinkIdentity(userID, provider string) error {
	identities, err := m.GetUserIdentities(userID)
	if err != nil {
		return err
	}

	found := false
	for _, id := range identities {
		if id.Provider == provider {
			found = true
			break
		}
	}
	if !found {
		return auth.ErrNotFound
	}

	if len(identities) <= 1 {
		return auth.ErrCannotUnlink
	}

	qb := m.db.Query(&Identity{}).Where(Identity_.UserId).Eq(userID).Where(Identity_.Provider).Eq(provider)
	var results IdentityList
	err = qb.ReadList(&results)
	if err != nil {
		return err
	}
	if len(results) > 0 {
		return m.db.Delete(results[0], orm.Eq(Identity_.Id, results[0].Id))
	}
	return auth.ErrNotFound
}
