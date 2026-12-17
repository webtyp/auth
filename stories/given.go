// Package stories holds the user stories of the access domain (H-ACCESS-<NN>): signing in and what a person sees
// once inside. They run with webtyp.com/apptest against the consuming app; the app passes Given.
package stories

import (
	"webtyp.com/apptest"
	"webtyp.com/model"
	"webtyp.com/widget"
)

// Given is what the access stories need from the app: only what its chassis looks like. The people and devices
// they sign in with are created through the app's own doors (the first setup), never by the app.
type Given struct {
	MenuEntry     widget.Class // the class the app's chassis gives each menu entry (layout/platformd: platformd.ClsNavItem)
	SignInMessage widget.Class // where the sign-in screen writes what the last attempt answered (layout/login: login.ClsMessage)

	// AddPersonWithoutRole adds, from the administrator's session, a person who may sign in but holds no permission
	// role (mjosefa-cms: staff_manager/stories.AddProfessional).
	AddPersonWithoutRole func(admin *apptest.Session, rut, name string)
	// AdminOnlyRead is a GET path only an administrator may read (mjosefa-cms: the staff list operation).
	AdminOnlyRead string
	// SignedInRead is a GET path any signed-in person may read: the crud read me (rpc.DefaultPrefix + "/user/me").
	SignedInRead string
	// DeactivatePerson takes away, from the administrator's session, the right of the person named name to work in the
	// app, on the screen where the app does it (mjosefa-cms: staff_manager/stories.DeactivateProfessional, «Activo» off).
	DeactivatePerson func(admin *apptest.Session, name string)
	// TenantCreate is the POST path that creates a record of an entity kept per tenant (mjosefa-cms: the patient,
	// rpc.DefaultPrefix + "/client_directory/client").
	TenantCreate string
	// TenantRecord returns a new valid record for TenantCreate, with tenant_id and every field only the server writes
	// left empty (mjosefa-cms: a patient with a valid RUT). The story fills them itself.
	TenantRecord func() model.Model
	// SignOut ends the session from the screen, as the person does (mjosefa-cms: «Log out» in the user menu).
	SignOut func(s *apptest.Session)
}

// All are the access stories, in id order.
var All = apptest.Stories[Given]{SignInWithRUTSeesMenu, UnregisteredDeviceCannotSignIn, NoRoleSeesLessAndIsRefused, DeactivatedPersonIsSignedOut, ClientCannotChooseTenant, SignOutLeavesNothingOnTheDevice}
