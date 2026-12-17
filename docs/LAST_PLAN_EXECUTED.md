# Plan: Invitaciones de passkey, duración propia del segundo factor, setup unificado y limitador (D4, D6, D9, D10)

> Ejecutado en local (F2 + F4b). Decisiones en `webtyp/docs/ACCESS_STEP_UP_MASTER_PLAN.md`.

## Resumen
- **Invitación de 10 dígitos (`PasskeyInvitation`):** código único generado por un administrador con segundo factor vigente o por el setup inicial unificado; SHA-256, TTL de 15 min, máximo 5 intentos y limitador por IP.
- **Sin `freshLoginWindow` ni `ChallengeRecentLogin`:** eliminados de `auth/passkey`.
- **Limitador IP en `verifyOptions` anónimo:** `verify/options` revisa el limitador por IP antes de emitir desafíos; `remove` y la revocación cierran las sesiones de segundo factor del usuario (`StepUpIssuer.RevokeStepUp`).
- **Setup unificado en `trusted_ip`:** `WithFirstAdminSetup` emite la primera invitación de passkey (`Ports.IssueFirstPasskey`) y `trusted_ip/entry` la enrolla al completar el setup.
- **Duración propia del segundo factor (`authority`):** `SecondFactorIdle` (15 min) y `SecondFactorMax` (2 h) dependientes de la sesión principal en `resolve`; el login con passkey emite ambas sesiones.
- **`passkey/wire` y `passkey/entry`:** DTOs/rutas sin `syscall/js` en `passkey/wire`; `passkey/entry` recibe las ceremonias de passkey vía `view.BrowserDeps.Device.(webauthn.PasskeyDevice)`.
