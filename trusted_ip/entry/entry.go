// Package entry is the browser half of trusted-device sign-in: the entry screen the app lists in its browser side. A
// package of its own, so the server and the edge, which import trustedip, never reach dom:
//
//	browser.Browser{…, SignIn: []view.EntryScreen{trustedipentry.Screen}}
package entry

import (
	"webtyp.com/auth"
	passkeyentry "webtyp.com/auth/passkey/entry"
	trustedip "webtyp.com/auth/trusted_ip"
	. "webtyp.com/dom"
	"webtyp.com/fetch"
	"webtyp.com/fmt"
	"webtyp.com/form"
	"webtyp.com/json"
	"webtyp.com/lang"
	"webtyp.com/model"
	"webtyp.com/view"
)

// The screen asks its own route which form applies at this door (ARCHITECTURE D78): 404 = not open here (the
// Internet), "required" = first setup, otherwise the key form.
const (
	statusNotFound              = 404
	textSignIn        lang.Text = "Sign in"
	textCreateAdmin   lang.Text = "Create administrator"
	textSetupFailed   lang.Text = "The administrator could not be created. Check the RUT entered."
	textLoginDenied   lang.Text = "Access not authorized on this device"
	textLoginSubtitle lang.Text = "Enter your key to continue"
	textSetupSubtitle lang.Text = "First setup: create the administrator"
	loginWrapperID              = "login-wrapper"
	setupWrapperID              = "setup-wrapper"
	fieldCode                   = "code"
)

// Screen is the trusted-device entry screen at this door (a view.EntryScreen): the first-setup form while no
// administrator exists, the key form otherwise, and open=false from the Internet.
func Screen(d view.BrowserDeps, done func(view.Entry, bool, error)) {
	fetch.Get(auth.PathSetup).Send(func(resp *fetch.Response, err error) {
		switch {
		case err != nil:
			done(view.Entry{}, false, err)
		case resp == nil:
			done(view.Entry{}, false, trustedip.ErrAdminsUnreadable)
		case resp.Status == statusNotFound:
			done(view.Entry{}, false, nil)
		case resp.Status != 200:
			done(view.Entry{}, false, trustedip.ErrAdminsUnreadable)
		case string(resp.Body()) == auth.SetupRequired:
			e, err := setupEntry(d)
			done(e, err == nil, err)
		default:
			e, err := loginEntry(d)
			done(e, err == nil, err)
		}
	})
}

func loginEntry(d view.BrowserDeps) (view.Entry, error) {
	message := NewString("")
	data := &auth.RUTLoginData{}
	f, err := form.New(loginWrapperID, data, d.IDs)
	if err != nil {
		return view.Entry{}, err
	}
	skipValidation(f.Input(fieldCode))
	f.SubmitLabel(lang.Translate(textSignIn).String())
	f.OnSubmit(func(fd model.Fielder, done func(error)) {
		post(auth.PathLoginRUT, data, done, func() {
			msg := lang.Translate(textLoginDenied).String()
			message.Set(msg)
			done(fmt.Err(msg))
		})
	})
	return view.Entry{Subtitle: textLoginSubtitle, Form: f.Render(), Message: message}, nil
}

func setupEntry(d view.BrowserDeps) (view.Entry, error) {
	message := NewString("")
	data := &auth.SetupData{}
	f, err := form.New(setupWrapperID, data, d.IDs)
	if err != nil {
		return view.Entry{}, err
	}
	skipValidation(f.Input(fieldCode))
	f.SubmitLabel(lang.Translate(textCreateAdmin).String())
	f.OnSubmit(func(fd model.Fielder, done func(error)) {
		postSetup(d, auth.PathSetup, data, done, message, func() {
			msg := lang.Translate(textSetupFailed).String()
			message.Set(msg)
			done(fmt.Err(msg))
		})
	})
	return view.Entry{Subtitle: textSetupSubtitle, Form: f.Render(), Message: message}, nil
}

// skipValidation lets any text through to the server so client-side rules do not reveal the credential format.
func skipValidation(inp any) {
	if s, ok := inp.(interface{ SetSkipValidation(bool) }); ok {
		s.SetSkipValidation(true)
	}
}

type setupInvitationResp struct{ Invitation string }

func (r *setupInvitationResp) IsNil() bool { return r == nil }
func (r *setupInvitationResp) DecodeFields(rd model.FieldReader) {
	r.Invitation, _ = rd.String("invitation")
}

// postSetup sends setup data; if the server returns a passkey invitation, it enrolls the first passkey before reloading.
func postSetup(d view.BrowserDeps, path string, data model.Encodable, done func(error), message *SignalString, refused func()) {
	var out []byte
	if err := json.Encode(data, &out); err != nil {
		done(err)
		return
	}
	fetch.Post(path).ContentTypeJSON().Body(out).Send(func(resp *fetch.Response, err error) {
		if err != nil {
			done(err)
			return
		}
		if resp.Status != 200 {
			refused()
			return
		}
		var body setupInvitationResp
		if len(resp.Body()) > 0 && json.Decode(string(resp.Body()), &body) == nil && body.Invitation != "" {
			go func() {
				if err := passkeyentry.Enroll(d, body.Invitation); err != nil {
					message.Set(err.Error())
					done(err)
					return
				}
				Navigate("")
				done(nil)
			}()
			return
		}
		Navigate("")
		done(nil)
	})
}

// post sends data to path; on success the page reloads into the session the server just issued.
func post(path string, data model.Encodable, done func(error), refused func()) {
	var out []byte
	if err := json.Encode(data, &out); err != nil {
		done(err)
		return
	}
	fetch.Post(path).ContentTypeJSON().Body(out).Send(func(resp *fetch.Response, err error) {
		if err != nil {
			done(err)
			return
		}
		if resp.Status != 200 {
			refused()
			return
		}
		Navigate("")
		done(nil)
	})
}

var _ view.EntryScreen = Screen
