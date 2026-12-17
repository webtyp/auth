package wire

import "webtyp.com/model"

const (
	PathRegisterOptions = "/passkey/register/options"
	PathRegister        = "/passkey/register"
	PathVerifyOptions   = "/passkey/verify/options"
	PathVerify          = "/passkey/verify"
	PathList            = "/passkey/list"
	PathDelete          = "/passkey/delete"
	PathInvite          = "/passkey/invitations"
	PathRevoke          = "/passkey/revoke"
	PathSetup           = "/passkey/setup"
	PathSetupOptions    = "/passkey/setup/options"
	HeaderInvitation    = "X-Passkey-Invitation"
)

type RegisterOptions struct {
	Challenge          string
	RPID               string
	UserID             string
	UserName           string
	ExcludeCredentials []string
}

func (o *RegisterOptions) IsNil() bool { return o == nil }
func (o *RegisterOptions) EncodeFields(w model.FieldWriter) {
	w.String("challenge", o.Challenge)
	w.String("rpId", o.RPID)
	w.String("userId", o.UserID)
	w.String("userName", o.UserName)
	writeStrings(w, "excludeCredentials", o.ExcludeCredentials)
}
func (o *RegisterOptions) DecodeFields(r model.FieldReader) {
	o.Challenge, _ = r.String("challenge")
	o.RPID, _ = r.String("rpId")
	o.UserID, _ = r.String("userId")
	o.UserName, _ = r.String("userName")
	o.ExcludeCredentials = readStrings(r, "excludeCredentials")
}

type VerifyOptions struct {
	Challenge        string
	RPID             string
	AllowCredentials []string
}

func (o *VerifyOptions) IsNil() bool { return o == nil }
func (o *VerifyOptions) EncodeFields(w model.FieldWriter) {
	w.String("challenge", o.Challenge)
	w.String("rpId", o.RPID)
	writeStrings(w, "allowCredentials", o.AllowCredentials)
}
func (o *VerifyOptions) DecodeFields(r model.FieldReader) {
	o.Challenge, _ = r.String("challenge")
	o.RPID, _ = r.String("rpId")
	o.AllowCredentials = readStrings(r, "allowCredentials")
}

func readStrings(r model.FieldReader, field string) []string {
	a, _ := r.Array(field)
	if a == nil {
		return nil
	}
	vals := make([]string, a.Len())
	for i := 0; i < a.Len(); i++ {
		vals[i] = a.String(i)
	}
	return vals
}

func writeStrings(w model.FieldWriter, field string, vals []string) {
	a := w.Array(field, len(vals))
	for _, v := range vals {
		a.String(v)
	}
}
