// Package me is who the caller is, as the browser reads it: the profile of the signed-in user and the grants they hold.
// It holds nothing of the server, so the browser imports it instead of webtyp.com/auth/authority, the module that
// answers the read.
package me

import "webtyp.com/model"

// MeModel is who the caller is: a read of crud that answers one row, the profile of the signed-in user and the
// grants they hold in the project. The rule reads the caller from crud.CurrentUser and takes no id, so nobody can
// read another person's profile. Any signed-in person may read it: authority.DefaultGrants holds that grant.
var MeModel = model.Definition{
	Name:  "me",
	Allow: model.Read,
	Rules: model.Rules{Read: model.AddMyBusinessRule},
	Fields: model.Fields{
		{Name: "id", Type: model.Text()},
		{Name: "name", Type: model.Text()},
		{Name: "email", Type: model.Text()},
		{Name: "avatar", Type: model.Text()},
		{Name: "grants", Type: model.StructSlice(&MeGrantModel)},
	},
}

// MeGrantModel is one grant of the caller: the resource and its actions as model.Action.String() writes them ("crud").
var MeGrantModel = model.Definition{
	Name: "me_grant",
	Fields: model.Fields{
		{Name: "resource", Type: model.Text()},
		{Name: "actions", Type: model.Text()},
	},
}
