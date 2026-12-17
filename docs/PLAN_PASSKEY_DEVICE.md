---
PLAN: "fix(auth): passkey/entry recibe las ceremonias como valor y compila en el servidor; tests y stories sin etiquetas wasm"
EXECUTOR: local
REVIEWER: none
---

> Lee `AGENTS.md` en la raíz del repo antes de cualquier cambio.
> Termina por tu cuenta: cuando la verificación de entrega pase, marca la fase en el master y sigue con la siguiente.

# Plan: `passkey/entry` sin `webauthn/frontend` + lados de `auth` (ACCESS_STEP_UP D11 = P9 A, F4b)

## Requisitos (en local, con `replace`)
- `webtyp/webauthn` con `docs/PLAN.md` hecho (`webauthn.Ceremonies`, `frontend.Ceremonies{}`).
- `webtyp/view` con `view.Device` y el campo `BrowserDeps.Device` (fila F4b-view del master).
- `auth` tiene tres módulos: la raíz, `tests/` (ya tiene `replace webtyp.com/auth => ..`) y `stories/`.
  - `auth/go.mod`: `replace webtyp.com/webauthn => ../webauthn` y `replace webtyp.com/view => ../view`.
  - `auth/tests/go.mod`: `replace webtyp.com/webauthn => ../../webauthn` y `replace webtyp.com/view => ../../view`.
  - `auth/stories/go.mod`: los mismos dos con `../../`, solo si `go build ./...` ahí los pide.
  - Luego `go mod tidy` en cada uno (hoy los tres están desordenados: `go build` pide entradas de `go.sum`). Nunca escribas hashes a mano.

## El fallo, verificado
```
cd ~/Dev/Project/webtyp/auth && go build ./passkey/entry/
→ imports webtyp.com/webauthn/frontend imports syscall/js: build constraints exclude all Go files
```
`passkeyentry.Screen` y `SecondFactor` los nombra `config/browser.go` de cada app, que compila también el servidor:
el servidor y los tests de `mjosefa-cms` dejan de compilar.

## Herramientas
```bash
go install webtyp.com/devflow/cmd/gotest@latest
go install webtyp.com/lang/cmd/langc@latest
```

## Búsqueda en el ecosistema
- Reusa `webauthn.Ceremonies` y `webauthn.PasskeyDevice` (nuevos en `webauthn`) y `view.BrowserDeps.Device` (nuevo en `view`). Nada nuevo en `auth`.
- Llamadas a las funciones exportadas de `passkey/entry`: solo `trusted_ip/entry/entry.go:130` (`passkeyentry.Enroll`).
- `SecondFactor()` lo llama `veltylabs/mjosefa-cms/config/browser.go:57` (fila del master, no de este plan).

## Etapa 1 — test que falla primero
Crea `tests/entry_on_server_test.go` (módulo `webtyp.com/auth/tests`, `package tests`; sin etiqueta de build; corre nativo):
```go
package tests

import (
	"testing"
	"time"

	passkeyentry "webtyp.com/auth/passkey/entry"
	trustedipentry "webtyp.com/auth/trusted_ip/entry"
	"webtyp.com/view"
)

// The entry screens are named by config/browser.go, which the server also compiles.
var (
	_ view.EntryScreen = passkeyentry.Screen
	_ view.EntryScreen = trustedipentry.Screen
)

// Without a device that runs passkeys the second factor fails with a clear error, before calling the server.
func TestSecondFactorWithoutPasskeysFails(t *testing.T) {
	got := make(chan error, 1)
	passkeyentry.SecondFactor(view.BrowserDeps{}).Verify(func(err error) { got <- err })
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("Verify without BrowserDeps.Device returned nil, want an error naming Browser.Device")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Verify without BrowserDeps.Device never answered")
	}
}
```
`cd tests && gotest -run TestSecondFactorWithoutPasskeysFails` debe fallar **al compilar** (el error de `syscall/js` de arriba y `SecondFactor` sin argumentos).

## Etapa 2 — `passkey/entry/entry.go`
1. Quita el import `webauthnfrontend "webtyp.com/webauthn/frontend"`.
2. Agrega junto a `errStatus`:
```go
// errNoPasskeys: the screen was built without a device that runs passkeys.
var errNoPasskeys = fmt.Err("This screen cannot use passkeys: the browser main must give appkit Browser.Device (appkit/frontend.Device{}).")

// passkeysOf asks the device the screen received for its passkey ceremonies; nil when it has none.
func passkeysOf(d view.BrowserDeps) webauthn.Ceremonies {
	if p, ok := d.Device.(webauthn.PasskeyDevice); ok {
		return p.Passkeys()
	}
	return nil
}
```
3. Firmas nuevas. Las internas reciben la capacidad; si es `nil` devuelven `errNoPasskeys` **antes** de cualquier `post`.
   `SignIn` y `Setup` pasan a no exportadas: nadie fuera del paquete las llama (**api-harness** regla 4).
   - `func signIn(passkeys webauthn.Ceremonies) error` — `webauthnfrontend.Get(` → `passkeys.Get(`.
   - `func setup(passkeys webauthn.Ceremonies, code, name string) error`.
   - `func createPasskey(passkeys webauthn.Ceremonies, optionsPath string, …)` — `webauthnfrontend.Create(` → `passkeys.Create(`.
   - La exportada, que usa `trusted_ip/entry`, recibe las dependencias de pantalla:
     `func Enroll(d view.BrowserDeps, invitationCode string) error` → `createPasskey(passkeysOf(d), …)`.
4. `SecondFactor` pasa a construirse con las dependencias de la pantalla (mismo patrón que `Screen`):
```go
// SecondFactor returns a view.SecondFactor backed by passkey verification and invitation enrollment, over the
// device's ceremonies (d.Device). The app names it in config/browser.go: SecondFactor: passkeyentry.SecondFactor.
func SecondFactor(d view.BrowserDeps) view.SecondFactor { return passkeySecondFactor{deps: d} }

type passkeySecondFactor struct{ deps view.BrowserDeps }
```
   `Verify` llama `signIn(passkeysOf(f.deps))`; `Enroll` llama `Enroll(f.deps, invitationCode)`.
5. `Screen(d, …)`: `signInEntry()` → `signInEntry(passkeysOf(d))` y dentro `signIn(passkeys)`; `setupEntry(d)` usa `setup(passkeysOf(d), data.Code, data.Name)`.
6. Actualiza el comentario del paquete: ya no dice «so the server and the edge never reach dom»; dice que compila en
   todas partes y pide las ceremonias al equipo (`d.Device.(webauthn.PasskeyDevice)`).

## Etapa 3 — `trusted_ip/entry/entry.go`
`postSetup` recibe `d view.BrowserDeps` como primer parámetro. Su única llamada está en `setupEntry(d)` (línea 88),
que ya tiene `d`. La línea 130 queda `passkeyentry.Enroll(d, body.Invitation)`.
`loginEntry` no cambia.

## Etapa 4 — lados: sin `wasm`/`!wasm` en tests ni stories
Regla (**project-layout** «Sides», **testing** «Separation by folder»): `tests/` y `stories/` corren nativos; ninguna
etiqueta `wasm`. Hoy: 46 archivos en `tests/` y 5 en `stories/` (48 `!wasm`, 1 `!wasm && !dev`, 2 `!wasm && dev`).
En cada uno:
- `//go:build !wasm` → borra la línea y la línea en blanco que la sigue.
- `//go:build !wasm && !dev` → `//go:build !dev`.
- `//go:build !wasm && dev` → `//go:build dev`.
- `//go:build stories` u otras sin `wasm`: no se tocan.

Comprueba con `grep -rn "go:build.*wasm" --include=*.go .` → sin salida. `authority/devlogin.go` (`dev`) y
`devlogin_off.go` (`!dev`) ya están bien.

## Etapa 5 — documentación
- `README.md` y `docs/ARCHITECTURE.md`: ejemplo `SecondFactor: passkeyentry.SecondFactor` (sin paréntesis) y una línea:
  «la pantalla pide las ceremonias al equipo (`view.BrowserDeps.Device`, que `appkit` llena con `Browser.Device`)».
- `docs/PLAN_STEP_UP.md` (ya ejecutado): su resumen pasa a `docs/LAST_PLAN_EXECUTED.md` y el archivo se borra.
- `langc sync .` (el texto nuevo de `errNoPasskeys`) y completa `lang.json`.

## Verificación de entrega
```bash
cd ~/Dev/Project/webtyp/auth
go build ./... && go vet ./...                                   # passkey/entry compila en el servidor
GOOS=js GOARCH=wasm go vet ./passkey/entry/ ./trusted_ip/entry/  # y en el navegador
grep -rn "webauthn/frontend" --include=*.go .                     # sin salida
grep -rn "go:build.*wasm" --include=*.go .                        # sin salida
gotest                                                            # verde, incluye TestSecondFactorWithoutPasskeysFails
(cd tests && gotest) && (cd stories && gotest)                   # verde en los módulos anidados
langc sync .                                                      # sin pendientes
```
Luego marca F4b-auth 🟢 local en `webtyp/docs/ACCESS_STEP_UP_MASTER_PLAN.md` y deja este archivo resumido en
`docs/LAST_PLAN_EXECUTED.md`. No publiques: `gopush` es F6.
