package tests

import (
	"testing"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
	"webtyp.com/auth/passkey"
	"webtyp.com/base64"
	"webtyp.com/crypto/asym"
	"webtyp.com/ddl"
	"webtyp.com/model"
	"webtyp.com/router"
	"webtyp.com/router/backend/mock"
	"webtyp.com/time"
)

func TestPasskey_FirstEnrollmentRejectedWithoutInvitation(t *testing.T) {
	env := setupPasskeyEnv(t)

	ctx := &mock.Context{InMethod: "POST", InPath: passkey.PathRegisterOptions}
	ctx.SetValue(router.ContextKeyNetwork, router.NetworkLocal)
	ctx.SetCookie(env.cMain)
	env.m.Authenticate()(func(c router.Context) { env.r.Invoke("POST", passkey.PathRegisterOptions, c.(*mock.Context)) })(ctx)

	if ctx.Status != 401 {
		t.Fatalf("expected 401 without invitation, got %d", ctx.Status)
	}
}

func TestPasskey_InvitationDiesAfterFiveWrongAttempts(t *testing.T) {
	env := setupPasskeyEnv(t)
	code, err := env.pk.CreateInvitation(env.userID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		ctx := &mock.Context{
			InMethod: "POST",
			InPath:   passkey.PathRegisterOptions,
			InBody:   []byte(`{"code":"00000-00000"}`),
		}
		ctx.SetValue(router.ContextKeyNetwork, router.NetworkLocal)
		ctx.SetCookie(env.cMain)
		env.m.Authenticate()(func(c router.Context) { env.r.Invoke("POST", passkey.PathRegisterOptions, c.(*mock.Context)) })(ctx)
		if ctx.Status != 401 {
			t.Fatalf("wrong attempt %d = %d, want 401", i+1, ctx.Status)
		}
	}
	ctx6 := &mock.Context{
		InMethod: "POST",
		InPath:   passkey.PathRegisterOptions,
		InBody:   []byte(`{"code":"` + code + `"}`),
	}
	ctx6.SetValue(router.ContextKeyNetwork, router.NetworkLocal)
	ctx6.SetCookie(env.cMain)
	env.m.Authenticate()(func(c router.Context) { env.r.Invoke("POST", passkey.PathRegisterOptions, c.(*mock.Context)) })(ctx6)
	if ctx6.Status != 401 {
		t.Fatalf("6th attempt with valid code = %d, want 401 (invitation dead)", ctx6.Status)
	}
}

func TestSecondFactor_ExpiresAfter15MinIdleAndRequiresMainSession(t *testing.T) {
	db := newTestDB(t)
	m, err := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := m.CreateUser("doc@clinic.cl", "Doc", "")
	if err != nil {
		t.Fatal(err)
	}

	ctxIssue := &mock.Context{InMethod: "POST", InPath: "/login"}
	if err := m.IssueSession(ctxIssue, u.Id); err != nil {
		t.Fatal(err)
	}
	if err := m.IssueStepUpSession(ctxIssue, u.Id); err != nil {
		t.Fatal(err)
	}
	cMain, okMain := ctxIssue.Cookie("__Host-session")
	cStep, okStep := ctxIssue.Cookie("__Host-" + authority.StepUpCookieName)
	if !okMain || !okStep {
		t.Fatalf("expected both cookies, got main=%v step=%v", okMain, okStep)
	}

	// Without main session cookie, step-up cookie alone must NOT authenticate.
	ctxNoMain := &mock.Context{InMethod: "GET", InPath: "/check"}
	ctxNoMain.SetCookie(cStep)
	p, err := m.CurrentPrincipal(ctxNoMain)
	if err == nil || p.Assurance == model.AssuranceMultiFactor {
		t.Fatalf("expected no MFA without main session, got p=%+v err=%v", p, err)
	}

	// Default SecondFactorIdle is 15m (900s): check stored step-up session has IdleSeconds == 900.
	sess, err := m.GetSession(cStep.Value)
	if err != nil {
		t.Fatal(err)
	}
	if sess.IdleSeconds != 15*time.Minute {
		t.Fatalf("step-up IdleSeconds = %d, want %d", sess.IdleSeconds, 15*time.Minute)
	}
	_ = cMain
}

func TestPasskey_RemoveRevokesStepUpSessions(t *testing.T) {
	env := setupPasskeyEnv(t)
	spki, _, _ := asym.GenerateKeyPair()
	credID := base64.URLEncode([]byte("cred_rev"))
	if _, err := env.db.RawConn().Exec("INSERT INTO passkey_credential (id, user_id, public_key, sign_count) VALUES (?, ?, ?, ?)", credID, env.userID, base64.URLEncode(spki), 0); err != nil {
		t.Fatal(err)
	}

	ctxStep := &mock.Context{InMethod: "POST", InPath: "/step"}
	if err := env.m.IssueStepUpSession(ctxStep, env.userID); err != nil {
		t.Fatal(err)
	}
	cStep, _ := ctxStep.Cookie("__Host-" + authority.StepUpCookieName)

	ctxDel := &mock.Context{InMethod: "POST", InPath: passkey.PathDelete, InBody: []byte(credID)}
	ctxDel.SetCookie(env.cMain)
	ctxDel.SetCookie(cStep)
	env.m.Authenticate()(func(c router.Context) { env.r.Invoke("POST", passkey.PathDelete, c.(*mock.Context)) })(ctxDel)
	if ctxDel.Status != 204 {
		t.Fatalf("delete = %d, want 204", ctxDel.Status)
	}

	ctxAfter := &mock.Context{InMethod: "GET", InPath: "/check"}
	ctxAfter.SetCookie(env.cMain)
	ctxAfter.SetCookie(cStep)
	p, _ := env.m.CurrentPrincipal(ctxAfter)
	if p.Assurance == model.AssuranceMultiFactor {
		t.Fatal("expected step-up session to be revoked after passkey delete")
	}
}

func TestPasskey_AnonymousVerifyOptionsRateLimited(t *testing.T) {
	db := newTestDB(t)
	if err := passkey.Migrate(db.RawConn(), db.RawConn().(ddl.Compiler)); err != nil {
		t.Fatal(err)
	}
	m, _ := authority.New(db, auth.Config{IDs: testIDs, Events: &mockPublisher{}})
	lim := auth.NewIPLimiter(1, 60, 60)
	lim.Fail("10.0.0.9")

	ports := m.Ports()
	ports.DB = db
	ports.Limiter = lim
	built, err := passkey.Mode{Origin: "https://app.example.com", WithoutSetup: true}.Build(ports)
	if err != nil {
		t.Fatal(err)
	}
	r := &mock.Router{}
	built.Mount(r)

	ctx := &mock.Context{InMethod: "POST", InPath: passkey.PathVerifyOptions}
	ctx.SetValue("RemoteAddr", "10.0.0.9:1234")
	r.Invoke("POST", passkey.PathVerifyOptions, ctx)
	if ctx.Status != 401 {
		t.Fatalf("rate-limited verify/options = %d, want 401", ctx.Status)
	}
	var list passkey.PasskeyChallengeList
	if err := db.Query(&passkey.PasskeyChallenge{}).ReadList(&list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("expected 0 challenges created when rate-limited, got %d", len(list))
	}
}
