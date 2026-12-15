package backend

import (
	"webtyp.com/auth"
	"webtyp.com/auth/devicepermit"
	"webtyp.com/ddl"
	"webtyp.com/fmt"
	"webtyp.com/model"
)

// Mode lets a device deliver what a signed-in person wrote on it after they sign out, for Days. It adds no way to
// sign in: list it beside the modes that do.
//
//	SignIn: []auth.Mode{trustedip.Mode{Devices: staffmanager.Definition}, devicepermit.Mode{}}
type Mode struct {
	Days int // how long a permit delivers; 0 = devicepermit.DefaultDays
}

// Build makes the request identifier with the pieces of p.
func (k Mode) Build(p auth.Ports) (auth.Authenticator, error) {
	if p.DB == nil || p.IDs == nil || p.Identities == nil {
		return nil, ErrPortsIncomplete
	}
	if k.Days < 0 {
		return nil, fmt.Err(errMsgNegativeDays, k.Days)
	}
	days := k.Days
	if days == 0 {
		days = devicepermit.DefaultDays
	}
	return &Authenticator{db: p.DB, ids: p.IDs, users: p.Identities, report: p.Report, days: days}, nil
}

// Migrate creates the device_permit table; the app's migration calls it because this mode keeps a table.
func (Mode) Migrate(conn ddl.Execer, c ddl.Compiler) error {
	sorted, err := ddl.TopologicalSort([]model.Model{&devicepermit.DevicePermit{}})
	if err != nil {
		return err
	}
	return ddl.New(conn, c).Sync(sorted...)
}

var (
	_ auth.Mode           = Mode{}
	_ auth.ModeWithTables = Mode{}
)
