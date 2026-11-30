package authority

import (
	"webtyp.com/auth/me"
	"webtyp.com/crud"
	"webtyp.com/model"
)

// ErrSignedInUserNotFound answers a read of me whose session points at a user that no longer exists.
const ErrSignedInUserNotFound model.NotFound = "the signed-in user no longer exists: sign in again"

// readMe answers me: one row, the profile of the caller and the grants they hold in the project. The caller comes from
// crud.CurrentUser and the filter is ignored, so nobody reads another person's profile. It is a function, not a method:
// me.Me is declared in webtyp.com/auth/me.
func readMe(a crud.CurrentUser, filter *me.Me, args crud.ReadArgs, m *Module) (model.ModelSlice, error) {
	if a.UserID == "" {
		return nil, ErrSignedInUserNotFound
	}
	u, err := m.GetUser(a.UserID)
	if err != nil {
		return nil, ErrSignedInUserNotFound
	}
	row := &me.Me{Id: u.Id, Name: u.Name, Email: u.Email, Avatar: u.Avatar}
	if perm := m.config.Permissions; perm != nil && perm.Grants != nil {
		grants, err := perm.Grants.SubjectGrants(perm.ProjectID, a.UserID)
		if err != nil {
			return nil, err
		}
		for _, g := range grants {
			if g.Actions == 0 {
				continue
			}
			row.Grants = append(row.Grants, me.MeGrant{Resource: string(g.Resource), Actions: g.Actions.String()})
		}
	}
	return &me.MeList{row}, nil
}
