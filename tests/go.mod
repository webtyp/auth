// Separate test module: isolates the real-database test deps (webtyp.com/sqlite
// and its modernc.org/* driver tree) so the root webtyp.com/auth module is not
// forced to carry them.
//
// The suite runs against real SQLite on purpose, not storage/mem: the properties
// under test here ARE database semantics — a UNIQUE email, two NULL emails that
// must not collide on that index, session expiry, transactional isolation.
// storage/mem enforces no constraints and ignores the SQL string it is handed,
// so those assertions would pass without testing anything. That divergence is
// not hypothetical: it is what hid the NULL-scan defect fixed by the
// NULLABLE_COLUMNS wave.
//
// gotest runs submodule directories that ./... does not reach, and since
// devflow v0.4.92 it merges their coverage profiles into the reported figure,
// so this split costs neither coverage nor an accurate number. On older gotest
// the percentage collapses to what the root packages' own tests cover (~1%);
// the real figure is always available directly:
//
//	cd tests && go test -coverpkg=webtyp.com/auth/... ./...
module webtyp.com/auth/tests

go 1.27.4

replace webtyp.com/auth => ..

require (
	modernc.org/sqlite v1.58.0
	webtyp.com/auth v0.0.181
	webtyp.com/base64 v0.0.6
	webtyp.com/crud v0.0.28
	webtyp.com/crypto v0.0.34
	webtyp.com/ddl v0.0.62
	webtyp.com/events v0.1.15
	webtyp.com/fmt v1.0.5
	webtyp.com/form v0.4.85
	webtyp.com/json v0.5.40
	webtyp.com/jwt v0.1.48
	webtyp.com/model v0.2.30
	webtyp.com/orm v0.12.45
	webtyp.com/router v0.5.17
	webtyp.com/securityevent v0.0.2
	webtyp.com/server v0.2.150
	webtyp.com/sitec v0.2.122
	webtyp.com/sqlite v0.3.36
	webtyp.com/time v0.6.8
	webtyp.com/unixid v0.3.1
	webtyp.com/user v0.3.14
)

require (
	github.com/HugoSmits86/nativewebp v1.2.1 // indirect
	github.com/cenkalti/backoff/v5 v5.0.3 // indirect
	github.com/disintegration/imaging v1.6.2 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/go-acme/lego/v4 v4.35.2 // indirect
	github.com/go-jose/go-jose/v4 v4.1.4 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/miekg/dns v1.1.72 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/smallstep/truststore v0.13.0 // indirect
	github.com/tdewolff/parse/v2 v2.25.0 // indirect
	golang.org/x/crypto v0.58.0 // indirect
	golang.org/x/image v0.45.0 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.61.0 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.43.0 // indirect
	golang.org/x/tools v0.51.0 // indirect
	howett.net/plist v1.0.1 // indirect
	modernc.org/libc v1.75.6 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
	webtyp.com/artifacts v0.1.1 // indirect
	webtyp.com/await v0.1.2 // indirect
	webtyp.com/buildassets v0.0.1 // indirect
	webtyp.com/calendar v0.1.0 // indirect
	webtyp.com/color v0.1.6 // indirect
	webtyp.com/components v0.8.86 // indirect
	webtyp.com/context v0.0.23 // indirect
	webtyp.com/country v0.0.2 // indirect
	webtyp.com/css v0.4.38 // indirect
	webtyp.com/dbus v0.1.1 // indirect
	webtyp.com/definitioncheck v0.0.10 // indirect
	webtyp.com/deploy v0.2.120 // indirect
	webtyp.com/device v0.1.3 // indirect
	webtyp.com/dom v0.13.35 // indirect
	webtyp.com/env v0.1.5 // indirect
	webtyp.com/escape v0.1.0 // indirect
	webtyp.com/fetch v0.1.34 // indirect
	webtyp.com/filepath v0.1.3 // indirect
	webtyp.com/files v0.0.4 // indirect
	webtyp.com/filetype v0.1.3 // indirect
	webtyp.com/font v0.0.5 // indirect
	webtyp.com/goesm v0.1.3 // indirect
	webtyp.com/html v0.0.36 // indirect
	webtyp.com/icons v0.0.47 // indirect
	webtyp.com/image v0.1.27 // indirect
	webtyp.com/input v0.2.9 // indirect
	webtyp.com/js v0.1.11 // indirect
	webtyp.com/keyring v0.2.10 // indirect
	webtyp.com/lang v0.1.24 // indirect
	webtyp.com/minify/v2 v2.25.1 // indirect
	webtyp.com/modfind v0.0.11 // indirect
	webtyp.com/msgtype v0.1.2 // indirect
	webtyp.com/pwa v0.2.24 // indirect
	webtyp.com/sqlt v0.0.17 // indirect
	webtyp.com/storage v0.2.9 // indirect
	webtyp.com/svg v0.3.45 // indirect
	webtyp.com/tinygo v1.0.2 // indirect
	webtyp.com/webauthn v0.1.16 // indirect
	webtyp.com/widget v0.6.59 // indirect
	webtyp.com/widgetstyle v0.0.2 // indirect
)

replace webtyp.com/model => ../../model

replace webtyp.com/router => ../../router

replace webtyp.com/crud => ../../crud
