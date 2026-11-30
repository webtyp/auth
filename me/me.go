package me

import (
	"webtyp.com/auth"
	"webtyp.com/crud"
	"webtyp.com/fetch"
	"webtyp.com/model"
	"webtyp.com/router"
)

// ModuleName is the module that answers the read of me: webtyp.com/auth/authority, whose Definition.Name it must
// equal (a test of auth checks it). The browser names the operation through this package and never imports authority.
const ModuleName = "user"

// opMe is the crud read of who is signed in. Nobody else names the operation or the route (api-harness rule 11).
var opMe = router.Operation{Module: ModuleName, Entity: MeModel.Name, Action: model.Read}

// Read asks the server who is signed in and hands the answer to done. ok is false when nobody is (no session, or the
// user no longer exists); err is not nil only when the server did not answer (model.ErrorUnreachable). It never waits:
// the page is built when the answer arrives.
//
//	me.Read(caller, func(m me.Me, ok bool, err error) { … })
func Read(caller router.Caller, done func(m Me, ok bool, err error)) {
	var rows MeList
	caller.Call(opMe, &crud.ReadArgs{}, &rows, func(e error) {
		switch {
		case e != nil && model.KindOf(e) == model.ErrorUnreachable:
			done(Me{}, false, e)
		case e != nil, len(rows) == 0 || rows[0] == nil:
			done(Me{}, false, nil)
		default:
			done(*rows[0], true, nil)
		}
	})
}

// SignOut ends the session of any mode, then calls done (the caller reloads the page).
//
//	me.SignOut(func() { dom.Navigate("") })
func SignOut(done func()) {
	fetch.Post(auth.PathLogout).Send(func(*fetch.Response, error) { done() })
}

// GrantList is the caller's permissions as model grants; an entry the server wrote illegibly grants nothing.
//
//	allowed := m.GrantList()
func (m Me) GrantList() []model.Grant {
	out := make([]model.Grant, 0, len(m.Grants))
	for _, g := range m.Grants {
		actions, err := model.ParseAction(g.Actions)
		if err != nil {
			continue
		}
		out = append(out, model.Grant{Resource: model.Resource(g.Resource), Actions: actions})
	}
	return out
}
