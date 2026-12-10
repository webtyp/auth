//go:build !wasm

package stories

import (
	"net/http"

	"webtyp.com/apptest"
)

// DeactivatedPersonIsSignedOut: a professional is working with an open session; the administrator deactivates them.
// Their open session stops answering at once and they cannot sign in again (SECURITY A2: a suspended person kept
// working and could come back in).
var DeactivatedPersonIsSignedOut = apptest.Story[Given]{
	ID:   "H-ACCESS-04",
	Says: "Al desactivar a una persona, su sesión abierta deja de servir y no puede volver a entrar",
	Run: func(app *apptest.RunningApp, g Given) {
		admin := app.NewSession()
		setUpFirstAdmin(admin, g)
		g.AddPersonWithoutRole(admin, personRUT, personName)

		person := enterApp(app.NewSession(), personRUT)
		person.ExpectPageText(personName)
		if status := person.StatusOf(g.SignedInRead); status != http.StatusOK {
			app.Fatalf("GET %s for a signed-in person answered %d, want %d", g.SignedInRead, status, http.StatusOK)
		}

		g.DeactivatePerson(admin, personName)

		person.ExpectStatus(g.SignedInRead, http.StatusUnauthorized) // their open session no longer identifies them
		again := app.NewSession().OpenHome()
		again.FillField(fieldCode, personRUT).Submit()
		again.Find(g.SignInMessage).ExpectSomeText()
		again.FindField(fieldCode).ExpectVisible()
	},
}
