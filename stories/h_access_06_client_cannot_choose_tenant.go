package stories

import (
	"webtyp.com/apptest"
	"webtyp.com/crud"
	"webtyp.com/json"
	"webtyp.com/model"
)

// ClientCannotChooseTenant: a signed-in person writes straight to the server a record that names another tenant, or
// that fills a field only the server writes; the server refuses both. The same record without them is created, so
// the refusal came from those fields (SECURITY: the tenant is the installation's, never the caller's).
var ClientCannotChooseTenant = apptest.Story[Given]{
	ID:   "H-ACCESS-06",
	Says: "Un cliente no puede elegir el tenant ni escribir campos del servidor al crear un registro",
	Run: func(app *apptest.RunningApp, g Given) {
		admin := app.NewSession()
		setUpFirstAdmin(admin, g)

		otherTenant := g.TenantRecord()
		if !fill(otherTenant, func(f model.Field) bool { return f.Name == crud.FieldTenant }) {
			app.Fatalf("TenantRecord %s has no %s field", otherTenant.ModelName(), crud.FieldTenant)
		}
		serverWritten := g.TenantRecord()
		if !fill(serverWritten, func(f model.Field) bool { return f.ServerOnly && f.Name != crud.FieldTenant }) {
			app.Fatalf("TenantRecord %s has no field only the server writes", serverWritten.ModelName())
		}
		for what, rec := range map[string]model.Model{"another tenant": otherTenant, "a server-only field": serverWritten} {
			if status := admin.PostStatus(g.TenantCreate, createBody(app, rec)); status < 400 || status >= 500 {
				app.Fatalf("POST %s with %s answered %d, want a 4xx refusal", g.TenantCreate, what, status)
			}
		}
		if status := admin.PostStatus(g.TenantCreate, createBody(app, g.TenantRecord())); status < 200 || status >= 300 {
			app.Fatalf("POST %s with a clean record answered %d, want 2xx", g.TenantCreate, status)
		}
	},
}

// fill gives the first field of rec that pick chooses a value no real one has, and reports whether there was one.
func fill(rec model.Model, pick func(model.Field) bool) bool {
	for i, f := range rec.Schema() {
		if !pick(f) {
			continue
		}
		switch p := rec.Pointers()[i].(type) {
		case *string:
			*p = "written-by-the-client"
		case *int64:
			*p = 1
		case *bool:
			*p = true
		default:
			continue
		}
		return true
	}
	return false
}

// createBody is the create request the browser would send for rec.
func createBody(app *apptest.RunningApp, rec model.Model) string {
	var body string
	if err := json.Encode(&crud.CreateArgs{Records: []model.Model{rec}}, &body); err != nil {
		app.Fatalf("encoding %s: %v", rec.ModelName(), err)
	}
	return body
}
