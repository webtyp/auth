package devicepermit

import "webtyp.com/fmt"

// ErrPortsIncomplete: the composition root gave Build no database, ids or users.
var ErrPortsIncomplete = fmt.Err("devicepermit: Ports needs DB, IDs and Identities")

const errMsgNegativeDays = "devicepermit: Mode.Days cannot be negative:"

// Reasons a signed request is refused (securityevent.LoginFailed).
const (
	reasonMalformed = "malformed permit"
	reasonNoKey     = "permit without idempotency key"
	reasonRead      = "permit on a read"
	reasonUnknown   = "unknown permit"
	reasonExpired   = "expired permit"
	reasonSignature = "bad permit signature"
	reasonInactive  = "permit of an inactive account"
)
