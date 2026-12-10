package frontend

import (
	"testing"

	"webtyp.com/auth/devicepermit"
	"webtyp.com/await"
	"webtyp.com/base64"
	"webtyp.com/crypto/asym"
)

const today = "2026-12-09"

// newKey makes and keeps a key for userID as Renew does, without a server, and returns its public half.
func newKey(t *testing.T, userID, permitID string) []byte {
	t.Helper()
	subtle, err := webCrypto()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := await.Promise(subtle.Call("generateKey", ecdsaP256(), false, usages()))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := await.Promise(subtle.Call("exportKey", "spki", pair.Get("publicKey")))
	if err != nil {
		t.Fatal(err)
	}
	if err := keep(userID, permitID, today, pair.Get("privateKey")); err != nil {
		t.Fatal(err)
	}
	return bytesFromJS(spki)
}

type signed struct {
	header, value string
	err           error
}

func signNow(s Signer, body []byte) signed {
	ch := make(chan signed, 1)
	s.Sign("POST", "/api/notes/note", "", "m1", body, func(h, v string, err error) { ch <- signed{h, v, err} })
	return <-ch
}

func onDay(userID, day string) Signer {
	return Signer{UserID: userID, Today: func() string { return day }}
}

// What the device signs, the server verifies with the public half; another body does not verify.
func TestSigner_ServerVerifiesWhatItSigned(t *testing.T) {
	pub := newKey(t, "u1", "p1")
	body := []byte(`{"text":"hola"}`)
	got := signNow(onDay("u1", today), body)
	if got.err != nil || got.header != devicepermit.Header {
		t.Fatalf("Sign = %q, %v; want header %q", got.header, got.err, devicepermit.Header)
	}
	if len(got.value) < 3 || got.value[:3] != "p1 " {
		t.Fatalf("value %q does not name permit p1", got.value)
	}
	sig, err := base64.URLDecode(got.value[3:])
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := asym.VerifyCompact(devicepermit.Message("POST", "/api/notes/note", "", "m1", body), sig, pub); err != nil || !ok {
		t.Fatalf("server verify = %v, %v; want true", ok, err)
	}
	if ok, _ := asym.VerifyCompact(devicepermit.Message("POST", "/api/notes/note", "", "m1", []byte(`{}`)), sig, pub); ok {
		t.Fatal("the signature verifies another body")
	}
}

// A key made on another day signs nothing and is forgotten.
func TestSigner_KeyFromAnotherDayIsForgotten(t *testing.T) {
	newKey(t, "u2", "p2")
	if got := signNow(onDay("u2", "2026-12-10"), []byte(`{}`)); got.err == nil {
		t.Fatal("a key from yesterday signed")
	}
	if rec, err := read("u2"); err != nil || rec.Truthy() {
		t.Fatalf("the old key is still on the device (err %v)", err)
	}
}

// After Forget nothing new is signed in that person's name.
func TestForget_NothingNewIsSigned(t *testing.T) {
	newKey(t, "u3", "p3")
	done := make(chan error, 1)
	Forget("u3", func(err error) { done <- err })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := signNow(onDay("u3", today), []byte(`{}`)); got.err == nil {
		t.Fatal("signed after Forget")
	}
}

// The kept key cannot be read out of the browser: whoever opens the database gets a key it can only use here.
func TestKey_CannotBeReadOut(t *testing.T) {
	newKey(t, "u4", "p4")
	rec, err := read("u4")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Get(fieldKey).Get("extractable").Bool() {
		t.Fatal("the kept key is extractable")
	}
}
