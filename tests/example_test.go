//go:build !wasm

package tests

import (
	"webtyp.com/auth"
	"webtyp.com/auth/authority"
	emailpassword "webtyp.com/auth/email_password"
	trustedip "webtyp.com/auth/trusted_ip"
	"webtyp.com/ddl"
	"webtyp.com/model"
	"webtyp.com/orm"
	"webtyp.com/router"
	"webtyp.com/server/httpd"
	"webtyp.com/sqlite"
	"webtyp.com/unixid"
)

func Example_mustCompile() {
	// 1. Establish database connection and wrap in ORM
	conn, err := sqlite.Open("app.db")
	if err != nil {
		panic(err)
	}
	db := orm.New(conn)

	// 2. Generate required ID Generator (e.g. webtyp/unixid)
	ids, err := unixid.NewUnixID()
	if err != nil {
		panic(err)
	}

	// 3. Migrate schema and initialize the pure authority orchestrator
	if err := authority.Migrate(db.RawConn(), db.RawConn().(ddl.Compiler)); err != nil {
		panic(err)
	}
	proxies := auth.TrustedProxies{CIDRs: []string{"10.0.0.0/8"}, Header: auth.HeaderXForwardedFor}
	m, err := authority.New(db, auth.Config{
		IDs:        ids,
		CookieName: "session",
		TokenTTL:   86400, // 24 hours
		// The reverse proxy in front of the server, and the header it writes the client's address in.
		Proxies: proxies,
	})
	if err != nil {
		panic(err)
	}

	// 5. Construct and configure authentication modes.
	// We inject Module 'm' which implements the narrow ports.
	epAuth := emailpassword.New(m, m, m.Ports().Report, emailpassword.WithProxies(proxies))
	devices := &fakeTrustedIP{allowed: map[string]string{}} // in an app: its register of trusted devices
	tiAuth := trustedip.New(m, devices, m, m.Ports().Report, proxies)

	// 6. Enable the authenticators in the authority orchestrator
	m.Enable(epAuth, tiAuth)

	// 7. Monta las rutas de user y arranca el servidor. El Router concreto lo crea
	//    httpd, no el paquete router. Authn corre el middleware de identidad de forma
	//    global; Authorize es el gate RBAC de las rutas que declaran .Requires(...).
	//    authority nunca decide permisos — eso vive en webtyp.com/rbac
	//    (rbac.Service.Can), inyectado aquí como Authorize; se omite construirlo
	//    en este ejemplo para no acoplarlo a esa librería hermana.
	srv := httpd.New(httpd.Config{
		Port:  "8080",
		Authn: m.Authenticate(), // router.Middleware: identifica al usuario, inyecta su ID en el ctx
		Authorize: func(userID string, resource model.Resource, action model.Action) bool {
			return false // en una app real: rbac.Service.Can
		},
	}).Mount(m) // m es un router.APIModule → monta POST /login, /logout, /login/rut

	// 8. Ruta propia protegida: se registra en el Router del server y declara su
	//    permiso; el Authorize configurado arriba lo hace cumplir.
	srv.Router().Get("/api/dashboard", func(ctx router.Context) {
		ctx.Write([]byte("Welcome to reports dashboard"))
	}).Requires("reports", model.Read)

	// 9. Seed the first administrator's identity. Roles/permissions are a
	// separate concern: create them with rbac.Service (webtyp.com/rbac)
	// and rb.AssignRole(admin.Id, roleID) — authority only ever creates the user.
	admin, err := m.CreateUser("admin@company.com", "Administrator", "")
	if err != nil {
		panic(err)
	}
	if err := emailpassword.SetPassword(m, admin.Id, "super-secure-admin-password", nil); err != nil {
		panic(err)
	}
}
