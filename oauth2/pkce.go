package oauth2

import (
	"crypto/sha256"

	"webtyp.com/base64"
	"webtyp.com/crypto/rand"
)

// pkceVerifierBytes is the randomness of a PKCE code verifier: 32 bytes give the 43 characters
// RFC 7636 asks as a minimum, all of them unreserved (URL-safe base64 without padding).
const pkceVerifierBytes = 32

// oauthPKCECookie carries the PKCE verifier of one flow from /oauth/<provider> to its callback,
// with the same attributes as the nonce cookie. A stolen authorization code is useless without
// it: the provider only trades the code for a token to whoever proves the verifier.
const oauthPKCECookie = "oauth_pkce"

// newPKCE returns a fresh verifier and its S256 challenge: base64url(sha256(verifier)).
func newPKCE() (verifier, challenge string, err error) {
	verifier, err = rand.SecretN(pkceVerifierBytes)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.URLEncode(sum[:]), nil
}
