package stories

import "webtyp.com/apptest"

// SignOutLeavesNothingOnTheDevice: a person works on a shared computer, so the app keeps their tables, their key and
// their permit on the device; when they sign out the device holds again only what it held before they came in (its
// own key) and their choices are gone, so whoever sits down next finds nothing of them (OFFLINE_FIRST D14, D20).
var SignOutLeavesNothingOnTheDevice = apptest.Story[Given]{
	ID:   "H-ACCESS-07",
	Says: "Al cerrar sesión no quedan en el equipo las tablas sin conexión ni las preferencias de la persona",
	Run: func(app *apptest.RunningApp, g Given) {
		person := app.NewSession()
		setUpFirstAdmin(person, g)
		g.SignOut(person)
		person.FindField(fieldCode).ExpectVisible() // back at the sign-in screen
		before := person.LocalRecords()

		signIn(person, g, adminRUT)
		person.ExpectLocalRecordsOtherThan(before) // the device keeps this person's tables while they work

		g.SignOut(person)
		person.FindField(fieldCode).ExpectVisible()
		person.ExpectLocalRecords(before)
		person.ExpectNoPersonChoices()
	},
}
