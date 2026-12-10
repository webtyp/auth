// Package devicepermit lets a device deliver later what a person wrote on it while signed in, without a session
// (D14 of the offline-first master plan): when the person signs in, the device makes a key that never leaves it and
// the server keeps the public half as a permit of that person; every change written on the device is signed when it
// is written, and the server accepts a signed change without a session until the permit ends. When the person signs
// out, or the day ends, the device forgets the key: what was already signed is still delivered, and nothing new can
// be signed in their name.
//
// The server side is the sign-in mode Mode (a request identifier, like clientassertion); the browser side is
// devicepermit/frontend.
package devicepermit

import (
	"webtyp.com/fmt"
	"webtyp.com/model"
)

// Header carries the permit and the signature of one request: "<permit id> <base64url signature>".
const Header = "Delivery-Permit"

// PathPermit is where a signed-in device registers the public half of its key (POST).
const PathPermit = "/devicepermit"

// DefaultDays is how long a permit delivers when Mode.Days is 0 (D14).
const DefaultDays = 7

const (
	name      = "device_permit"
	separator = " "
	lineBreak = '\n'
)

// Message is what a device signs and the server verifies for one request: method, path, query and idempotency key,
// one per line, then the body as sent. A signature never fits another request: another path, another body or a
// read is another message.
//
//	devicepermit.Message("POST", "/api/clinical_encounter/encounter", "", mutationID, body)
func Message(method, path, query, key string, body []byte) []byte {
	m := make([]byte, 0, len(method)+len(path)+len(query)+len(key)+4+len(body))
	for _, part := range []string{method, path, query, key} {
		m = append(m, part...)
		m = append(m, lineBreak)
	}
	return append(m, body...)
}

// Value is the Header value of a signed request.
func Value(permitID, signature string) string { return permitID + separator + signature }

// parseValue splits a Header value into the permit id and the base64url signature.
func parseValue(v string) (permitID, signature string, ok bool) {
	parts := fmt.Convert(v).Split(separator)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// Request is what a device sends to PathPermit: the public half of its new key.
type Request struct {
	PublicKey string // base64url SPKI DER of a P-256 key
}

func (r *Request) IsNil() bool                      { return r == nil }
func (r *Request) EncodeFields(w model.FieldWriter) { w.String(keyPublicKey, r.PublicKey) }
func (r *Request) DecodeFields(f model.FieldReader) { r.PublicKey, _ = f.String(keyPublicKey) }

// Answer is what PathPermit answers: the permit's id, which the device sends with every signed request, and until
// when it is accepted.
type Answer struct {
	ID    string
	Until int64 // Unix seconds
}

func (a *Answer) IsNil() bool { return a == nil }
func (a *Answer) EncodeFields(w model.FieldWriter) {
	w.String(keyID, a.ID)
	w.Int(keyUntil, a.Until)
}
func (a *Answer) DecodeFields(f model.FieldReader) {
	a.ID, _ = f.String(keyID)
	a.Until, _ = f.Int(keyUntil)
}

const (
	keyPublicKey = "public_key"
	keyID        = "id"
	keyUntil     = "until"
)
