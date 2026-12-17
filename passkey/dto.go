package passkey

import (
	"webtyp.com/auth/passkey/wire"
	"webtyp.com/model"
)

// Reasons recorded in EventPasskeyRejected.
const (
	reasonChallenge         = "passkey: challenge missing, expired or already used"
	reasonForeignCredential = "passkey: credential does not belong to this user"
)

type RegisterOptions = wire.RegisterOptions
type VerifyOptions = wire.VerifyOptions

// credentialList is the PathList body: id, created and last used of each credential.
type credentialList struct{ items PasskeyCredentialList }

func (l *credentialList) IsNil() bool { return l == nil }
func (l *credentialList) EncodeFields(w model.FieldWriter) {
	a := w.Array("credentials", len(l.items))
	for _, c := range l.items {
		a.Object(&credentialView{c})
	}
}

type credentialView struct{ c *PasskeyCredential }

func (v *credentialView) IsNil() bool { return v == nil }
func (v *credentialView) EncodeFields(w model.FieldWriter) {
	w.String("id", v.c.Id)
	w.Int("created_at", int64(v.c.CreatedAt))
	w.Int("last_used_at", int64(v.c.LastUsedAt))
}

type invitationCodeReq struct{ Code string }

func (r *invitationCodeReq) IsNil() bool { return r == nil }
func (r *invitationCodeReq) DecodeFields(rd model.FieldReader) {
	r.Code, _ = rd.String("code")
}

type userIDReq struct{ UserID string }

func (r *userIDReq) IsNil() bool { return r == nil }
func (r *userIDReq) DecodeFields(rd model.FieldReader) {
	r.UserID, _ = rd.String("user_id")
}
