package tests

import (
	"strings"
	"testing"

	"webtyp.com/auth/passkey"
	"webtyp.com/env"
	"webtyp.com/router/backend/mock"
)

func passkeyRPID(t *testing.T, mode passkey.Mode) string {
	t.Helper()
	e := newModeEnv(t)
	e.mount(t, mode)
	ctx := &mock.Context{InMethod: "POST", InPath: passkey.PathVerifyOptions}
	e.r.Invoke("POST", passkey.PathVerifyOptions, ctx)
	if ctx.Status != 0 && ctx.Status != 200 {
		t.Fatalf("POST %s = %d %s", passkey.PathVerifyOptions, ctx.Status, ctx.ResponseBody())
	}
	return string(ctx.ResponseBody())
}

func TestMode_OriginFromAppDomain(t *testing.T) {
	t.Setenv(env.AppDomain, "app.example.com")
	body := passkeyRPID(t, passkey.Mode{WithoutSetup: true})
	if !strings.Contains(body, `"rpId":"app.example.com"`) {
		t.Fatalf("got %s, want rpId app.example.com", body)
	}
}

func TestMode_OriginExplicitWins(t *testing.T) {
	t.Setenv(env.AppDomain, "app.example.com")
	body := passkeyRPID(t, passkey.Mode{Origin: "https://x.test", WithoutSetup: true})
	if !strings.Contains(body, `"rpId":"x.test"`) {
		t.Fatalf("got %s, want rpId x.test", body)
	}
}

func TestMode_OriginDevelopment(t *testing.T) {
	t.Setenv(env.AppDomain, "")
	body := passkeyRPID(t, passkey.Mode{WithoutSetup: true})
	if !strings.Contains(body, `"rpId":"localhost"`) {
		t.Fatalf("got %s, want rpId localhost", body)
	}
}
