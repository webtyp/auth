package devicepermit

import "webtyp.com/model"

// DevicePermitModel is one device's permit to deliver what a person wrote on it: the public half of a key that only
// that device holds, whose person it speaks for, and until when it is accepted.
var DevicePermitModel = model.Definition{
	Name: "device_permit",
	Fields: model.Fields{
		{Name: "id", Type: model.Text(), DB: &model.FieldDB{PK: true}},
		{Name: "user_id", Type: model.Text()},
		{Name: "public_key", Type: model.Text()}, // base64url SPKI DER of a P-256 key
		{Name: "created_at", Type: model.UnixTime()},
		{Name: "until", Type: model.UnixTime()},
	},
}
