// Package frontend is the browser side of devicepermit: it makes this device's key for a signed-in person, keeps it
// where no script can read it out (a non-extractable Web Crypto key in IndexedDB), signs every write dbsync queues,
// and forgets the key when the person signs out or the day ends.
package frontend

import (
	"webtyp.com/auth/devicepermit"
	"webtyp.com/await"
	"webtyp.com/base64"
	"webtyp.com/fetch"
	"webtyp.com/fmt"
	"webtyp.com/js"
	"webtyp.com/json"
)

const (
	dbName      = "devicepermit"
	dbVersion   = 1
	storeName   = "keys"
	fieldPermit = "permit"
	fieldKey    = "key"
	fieldDay    = "day"
	statusOK    = 200
)

const (
	errMsgNoWebCrypto = "devicepermit: Web Crypto (crypto.subtle) is missing; serve the page over https"
	errMsgNoKey       = "devicepermit: no key here for this person"
	errMsgOtherDay    = "devicepermit: the key on this device is from another day"
	errMsgRegister    = "devicepermit: the server did not register the key:"
)

// Renew makes a new key for userID on this device, registers its public half at origin+devicepermit.PathPermit (the
// person must be signed in) and keeps it as the key of day, replacing the one before. What the old key signed keeps
// its permit until that permit ends. done runs once, from another goroutine.
//
//	frontend.Renew("", who.Id, zone.Date(time.NowUnix()), func(err error) { … })
func Renew(origin, userID, day string, done func(err error)) {
	go func() { done(renew(origin, userID, day)) }()
}

func renew(origin, userID, day string) error {
	subtle, err := webCrypto()
	if err != nil {
		return err
	}
	pair, err := await.Promise(subtle.Call("generateKey", ecdsaP256(), false, usages()))
	if err != nil {
		return err
	}
	spki, err := await.Promise(subtle.Call("exportKey", "spki", pair.Get("publicKey")))
	if err != nil {
		return err
	}
	permitID, err := register(origin, base64.URLEncode(bytesFromJS(spki)))
	if err != nil {
		return err
	}
	return keep(userID, permitID, day, pair.Get("privateKey"))
}

// register sends the public key and answers the permit id.
func register(origin, publicKey string) (string, error) {
	var body []byte
	if err := json.Encode(&devicepermit.Request{PublicKey: publicKey}, &body); err != nil {
		return "", err
	}
	type result struct {
		status int
		body   []byte
		err    error
	}
	ch := make(chan result, 1)
	fetch.Post(origin + devicepermit.PathPermit).ContentTypeJSON().Body(body).Send(func(resp *fetch.Response, err error) {
		if err != nil {
			ch <- result{err: err}
			return
		}
		ch <- result{status: resp.Status, body: resp.Body()}
	})
	r := <-ch
	if r.err != nil {
		return "", r.err
	}
	if r.status != statusOK {
		return "", fmt.Err(errMsgRegister, r.status)
	}
	a := &devicepermit.Answer{}
	if err := json.Decode(r.body, a); err != nil {
		return "", err
	}
	return a.ID, nil
}

// Forget deletes userID's key on this device: nothing new can be signed in their name. done runs once, from another
// goroutine.
//
//	frontend.Forget(who.Id, func(err error) { … })
func Forget(userID string, done func(err error)) {
	go func() { done(forget(userID)) }()
}

func forget(userID string) error {
	store, err := openStore("readwrite")
	if err != nil {
		return err
	}
	_, err = await.Event(store.Call("delete", userID), "success", "error")
	return err
}

// Signer signs with UserID's key on this device; it is a dbsync.Signer. A key made on another day than Today is
// forgotten and nothing is signed (D5: a person works offline only on the day they signed in).
//
//	dbsync.ClientConfig{…, Signer: frontend.Signer{UserID: who.Id, Today: func() string { return zone.Date(time.NowUnix()) }}}
type Signer struct {
	UserID string
	Today  func() string // the installation's date now ("2026-12-09")
}

// Sign signs one request as dbsync will send it; done runs once, from another goroutine.
func (s Signer) Sign(method, path, query, key string, body []byte, done func(header, value string, err error)) {
	go func() {
		value, err := s.sign(devicepermit.Message(method, path, query, key, body))
		if err != nil {
			done("", "", err)
			return
		}
		done(devicepermit.Header, value, nil)
	}()
}

func (s Signer) sign(message []byte) (string, error) {
	subtle, err := webCrypto()
	if err != nil {
		return "", err
	}
	rec, err := read(s.UserID)
	if err != nil {
		return "", err
	}
	if !rec.Truthy() {
		return "", fmt.Err(errMsgNoKey)
	}
	if rec.Get(fieldDay).String() != s.Today() {
		if err := forget(s.UserID); err != nil {
			return "", err
		}
		return "", fmt.Err(errMsgOtherDay)
	}
	sig, err := await.Promise(subtle.Call("sign", ecdsaSHA256(), rec.Get(fieldKey), bytesToJS(message)))
	if err != nil {
		return "", err
	}
	return devicepermit.Value(rec.Get(fieldPermit).String(), base64.URLEncode(bytesFromJS(sig))), nil
}

// keep stores userID's key: the permit id, the CryptoKey itself (IndexedDB keeps a CryptoKey as is, still
// non-extractable) and the day it was made.
func keep(userID, permitID, day string, key js.Value) error {
	store, err := openStore("readwrite")
	if err != nil {
		return err
	}
	rec := js.Global().Get("Object").New()
	rec.Set(fieldPermit, permitID)
	rec.Set(fieldKey, key)
	rec.Set(fieldDay, day)
	_, err = await.Event(store.Call("put", rec, userID), "success", "error")
	return err
}

// read is userID's stored record; undefined when there is none.
func read(userID string) (js.Value, error) {
	store, err := openStore("readonly")
	if err != nil {
		return js.Value{}, err
	}
	req := store.Call("get", userID)
	if _, err := await.Event(req, "success", "error"); err != nil {
		return js.Value{}, err
	}
	return req.Get("result"), nil
}

// openStore opens the keys store in a new transaction of mode ("readonly", "readwrite").
func openStore(mode string) (js.Value, error) {
	req := js.Global().Get("indexedDB").Call("open", dbName, dbVersion)
	upgrade := js.FuncOf(func(js.Value, []js.Value) any {
		req.Get("result").Call("createObjectStore", storeName)
		return nil
	})
	defer upgrade.Release()
	req.Set("onupgradeneeded", upgrade)
	if _, err := await.Event(req, "success", "error"); err != nil {
		return js.Value{}, err
	}
	return req.Get("result").Call("transaction", storeName, mode).Call("objectStore", storeName), nil
}

func webCrypto() (js.Value, error) {
	c := js.Global().Get("crypto")
	if !c.Truthy() || !c.Get("subtle").Truthy() {
		return js.Value{}, fmt.Err(errMsgNoWebCrypto)
	}
	return c.Get("subtle"), nil
}

func ecdsaP256() js.Value {
	o := js.Global().Get("Object").New()
	o.Set("name", "ECDSA")
	o.Set("namedCurve", "P-256")
	return o
}

func ecdsaSHA256() js.Value {
	o := js.Global().Get("Object").New()
	o.Set("name", "ECDSA")
	o.Set("hash", "SHA-256")
	return o
}

func usages() js.Value {
	a := js.Global().Get("Array").New(2)
	a.SetIndex(0, "sign")
	a.SetIndex(1, "verify")
	return a
}

func bytesToJS(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

// bytesFromJS copies an ArrayBuffer (what crypto.subtle resolves to).
func bytesFromJS(buf js.Value) []byte {
	a := js.Global().Get("Uint8Array").New(buf)
	b := make([]byte, a.Get("length").Int())
	js.CopyBytesToGo(b, a)
	return b
}
