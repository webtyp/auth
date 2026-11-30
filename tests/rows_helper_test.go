package tests

import (
	"crypto/sha256"
	"encoding/hex"

	"webtyp.com/auth"
	"webtyp.com/auth/authority"
)

// rowOf is the stored model of a contract session: the two types have the same fields, so a conversion is enough.
func rowOf(s auth.Session) *authority.Session {
	r := authority.Session(s)
	r.Id = sessionRowKey(s.Id)
	return &r
}

// sessionRowKey is how the session table keeps a session id: its SHA-256 in hex (the cookie carries the id).
func sessionRowKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}
