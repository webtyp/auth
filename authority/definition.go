package authority

import (
	"webtyp.com/auth/me"
	"webtyp.com/input"
	"webtyp.com/model"
)

var UserModel = model.Definition{
	Name:  "user",
	Allow: model.Create | model.Read | model.Update | model.Delete,
	Rules: model.Rules{Create: model.AddMyBusinessRule, Read: model.HaveNoBusinessRule, Update: model.AddMyBusinessRule, Delete: model.AddMyBusinessRule},
	Fields: model.Fields{
		{Name: "id", Type: model.Text(), DB: &model.FieldDB{PK: true}, OmitEmpty: true, ServerOnly: true},
		{Name: "email", Type: input.Email(), OmitEmpty: true, DB: &model.FieldDB{Unique: true}, Item: model.ItemDescription},
		{Name: "name", Type: input.Text(), Item: model.ItemLabel},
		{Name: "phone", Type: input.Phone()},
		{Name: "status", Type: model.Text(), ServerOnly: true},
		{Name: "avatar", Type: model.Text(), ServerOnly: true},
		{Name: "created_at", Type: model.UnixTime(), ServerOnly: true},
	},
}

var SessionModel = model.Definition{
	Name: "session",
	Fields: model.Fields{
		{Name: "id", Type: model.Text(), DB: &model.FieldDB{PK: true}},
		{Name: "user_id", Type: model.Text(), DB: &model.FieldDB{RefColumn: "id"}, Ref: &UserModel},
		{Name: "expires_at", Type: model.UnixTime()},
		{Name: "ip", Type: model.Text()},
		{Name: "user_agent", Type: model.Text()},
		{Name: "created_at", Type: model.UnixTime()},
		{Name: "absolute_at", Type: model.UnixTime()},
		{Name: "idle_seconds", Type: model.UnixTime()},
		{Name: "assurance", Type: model.Int()},
	},
}

var IdentityModel = model.Definition{
	Name: "identity",
	Fields: model.Fields{
		{Name: "id", Type: model.Text(), DB: &model.FieldDB{PK: true}},
		{Name: "user_id", Type: model.Text(), DB: &model.FieldDB{RefColumn: "id"}, Ref: &UserModel},
		{Name: "provider", Type: model.Text()},
		{Name: "provider_id", Type: model.Text()},
		{Name: "email", Type: model.Text()},
		{Name: "created_at", Type: model.UnixTime()},
	},
}

var OAuthStateModel = model.Definition{
	Name: "oauth_state",
	Fields: model.Fields{
		{Name: "state", Type: model.Text(), DB: &model.FieldDB{PK: true}},
		{Name: "nonce_hash", Type: model.Text()},
		{Name: "provider", Type: model.Text()},
		{Name: "expires_at", Type: model.UnixTime()},
		{Name: "created_at", Type: model.UnixTime()},
	},
}

// Definition declara el módulo: usuarios y «quién soy» por crud; sesiones, identidades y estado OAuth son internas.
// «Quién soy» (me.MeModel) vive en webtyp.com/auth/me para que el navegador lo lea sin importar este paquete; Name debe
// ser igual a me.ModuleName.
var Definition = model.ModuleDefinition{
	Name:     "user", // el prefijo wire y RBAC de siempre
	Entities: []model.Definition{UserModel, me.MeModel, SessionModel, IdentityModel, OAuthStateModel},
}

// DefaultGrants is what every signed-in person may do with this module: read who they are. The composition root
// applies it to rbac.RoleAuthenticated, like any module's default grants.
var DefaultGrants = []model.Grant{{Resource: model.Resource(me.MeModel.Name), Actions: model.Read}}
