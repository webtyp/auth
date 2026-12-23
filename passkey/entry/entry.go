// Package entry is the browser half of passkey sign-in: sign
// in, enroll, the first-administrator setup with the one-time code, and the entry screen the app lists in its browser
// side. A package of its own, so the server and the edge, which import passkey, never reach dom; it compiles
// everywhere and asks the device it received (d.Device.(webauthn.PasskeyDevice)) for passkey ceremonies:
//
//	browser.Browser{…, SignIn: []view.EntryScreen{passkeyentry.Screen}}
package entry

import (
	"errors"

	"webtyp.com/auth"
	passkey "webtyp.com/auth/passkey/wire"
	"webtyp.com/base64"
	. "webtyp.com/dom"
	"webtyp.com/fetch"
	"webtyp.com/fmt"
	"webtyp.com/form"
	. "webtyp.com/html"
	"webtyp.com/json"
	"webtyp.com/lang"
	"webtyp.com/model"
	"webtyp.com/view"
	"webtyp.com/webauthn"
	"webtyp.com/widget"
)

const errStatus = "passkey: server answered "

// errNoPasskeys: the screen was built without a device that runs passkeys.
var errNoPasskeys = fmt.Err("This screen cannot use passkeys: the browser main must give appkit Browser.Device (appkit/frontend.Device{}).")

// passkeysOf asks the device the screen received for its passkey ceremonies; nil when it has none.
func passkeysOf(d view.BrowserDeps) webauthn.Ceremonies {
	if p, ok := d.Device.(webauthn.PasskeyDevice); ok {
		return p.Passkeys()
	}
	return nil
}

// post wraps fetch.Post, waiting for the callback with a channel.
func post(path string, body []byte) (status int, data []byte, err error) {
	return postWithHeader(path, "", "", body)
}

func postWithHeader(path, headerName, headerValue string, body []byte) (status int, data []byte, err error) {
	ch := make(chan *fetch.Response, 1)
	errCh := make(chan error, 1)

	var req *fetch.Request
	if len(body) > 0 {
		req = fetch.Post(path).Body(body)
	} else {
		req = fetch.Post(path)
	}
	if headerName != "" && headerValue != "" {
		req = req.Header(headerName, headerValue)
	}

	req.Send(func(res *fetch.Response, e error) {
		if e != nil {
			errCh <- e
			return
		}
		ch <- res
	})

	select {
	case res := <-ch:
		return res.Status, res.Body(), nil
	case e := <-errCh:
		return 0, nil, e
	}
}

// signIn signs in with a passkey of this device: no session is needed. It blocks,
// so call it from a goroutine started by a click (webauthn.Ceremonies.Get requires it).
func signIn(passkeys webauthn.Ceremonies) error {
	if passkeys == nil {
		return errNoPasskeys
	}
	status, data, err := post(passkey.PathVerifyOptions, nil)
	if err != nil {
		return err
	}
	if status != 200 {
		return fmt.Err(errStatus, fmt.Convert(status).String())
	}

	var opts passkey.VerifyOptions
	if err := json.Decode(data, &opts); err != nil {
		return err
	}

	challenge, err := base64.URLDecode(opts.Challenge)
	if err != nil {
		return err
	}

	allowCredentials := make([][]byte, len(opts.AllowCredentials))
	for i, ac := range opts.AllowCredentials {
		allowCredentials[i], err = base64.URLDecode(ac)
		if err != nil {
			return err
		}
	}

	assertion, err := passkeys.Get(webauthn.GetOptions{
		RPID:             opts.RPID,
		Challenge:        challenge,
		AllowCredentials: allowCredentials,
		UserVerification: "required",
	})
	if err != nil {
		return err
	}

	status, _, err = post(passkey.PathVerify, []byte(assertion.RawResponse))
	if err != nil {
		return err
	}
	if status != 204 {
		return fmt.Err(errStatus, fmt.Convert(status).String())
	}

	return nil
}

// Enroll registers a passkey for the person signed in, on this device. First-time enrollment requires a valid
// invitationCode issued by an administrator; adding another passkey requires an active second-factor session.
func Enroll(d view.BrowserDeps, invitationCode string) error {
	return createPasskey(passkeysOf(d), passkey.PathRegisterOptions, nil, passkey.PathRegister, passkey.HeaderInvitation, invitationCode)
}

// setup creates the first administrator with the one-time code the server wrote in its log, enrolling their passkey
// on this device. Same blocking rule as signIn.
func setup(passkeys webauthn.Ceremonies, code, name string) error {
	var body []byte
	if err := json.Encode(&auth.SetupData{Code: code, Name: name}, &body); err != nil {
		return err
	}
	return createPasskey(passkeys, passkey.PathSetupOptions, body, passkey.PathSetup, "", "")
}

// SecondFactor returns a view.SecondFactor backed by passkey verification and invitation enrollment, over the
// device's ceremonies (d.Device). The app names it in config/browser.go: SecondFactor: passkeyentry.SecondFactor.
func SecondFactor(d view.BrowserDeps) view.SecondFactor { return passkeySecondFactor{deps: d} }

type passkeySecondFactor struct{ deps view.BrowserDeps }

func (f passkeySecondFactor) Verify(done func(error)) {
	go func() {
		if done != nil {
			done(signIn(passkeysOf(f.deps)))
		}
	}()
}

func (f passkeySecondFactor) Enroll(invitationCode string, done func(error)) {
	go func() {
		if done != nil {
			done(Enroll(f.deps, invitationCode))
		}
	}()
}

type setupCodeError struct{ status int }

func (e setupCodeError) Error() string { return fmt.Err(errStatus, fmt.Convert(e.status).String()).Error() }

type passkeyCeremonyError struct{ cause error }

func (e passkeyCeremonyError) Error() string { return e.cause.Error() }

func serverStatusError(status int) error {
	if status >= 400 && status < 500 {
		return setupCodeError{status: status}
	}
	return fmt.Err(errStatus, fmt.Convert(status).String())
}

// createPasskey asks optionsPath for registration options, creates the credential and sends it to finishPath.
func createPasskey(passkeys webauthn.Ceremonies, optionsPath string, optionsBody []byte, finishPath, headerName, headerValue string) error {
	if passkeys == nil {
		return passkeyCeremonyError{cause: errNoPasskeys}
	}
	status, data, err := postWithHeader(optionsPath, headerName, headerValue, optionsBody)
	if err != nil {
		return err
	}
	if status != 200 {
		return serverStatusError(status)
	}

	var opts passkey.RegisterOptions
	if err := json.Decode(data, &opts); err != nil {
		return err
	}
	challenge, err := base64.URLDecode(opts.Challenge)
	if err != nil {
		return err
	}
	userID, err := base64.URLDecode(opts.UserID)
	if err != nil {
		return err
	}

	// Note: CreateOptions in webtyp.com/webauthn does not support ExcludeCredentials
	cred, err := passkeys.Create(webauthn.CreateOptions{
		RPID:             opts.RPID,
		UserID:           userID,
		UserName:         opts.UserName,
		Challenge:        challenge,
		ResidentKey:      true,
		UserVerification: "required",
	})
	if err != nil {
		return passkeyCeremonyError{cause: err}
	}

	status, _, err = postWithHeader(finishPath, headerName, headerValue, []byte(cred.RawResponse))
	if err != nil {
		return err
	}
	if status != 204 {
		return serverStatusError(status)
	}
	return nil
}

const (
	textSignInPasskey      lang.Text = "Sign in with a passkey"
	textPasskeySubtitle    lang.Text = "Unlock your phone or computer to continue"
	textPasskeyFailed      lang.Text = "Your passkey could not be verified"
	textCreateAdmin        lang.Text = "Create administrator"
	textSetupSubtitle      lang.Text = "First setup: create the administrator with your passkey"
	textSetupFailed        lang.Text = "Wrong code: check it and try again"
	textSetupPasskeyFailed lang.Text = "Passkey cancelled or not supported on this device"
	textSetupCodeLabel     lang.Text = "Setup code"
	textSetupCodeHelp      lang.Text = "Printed in the server log"
	setupWrapperID                   = "passkey-setup-wrapper"
	fieldSetupCode                   = "code"
)

func passkeySetupFields() []model.Field {
	fields := make([]model.Field, len(auth.SetupDataModel.Fields))
	copy(fields, auth.SetupDataModel.Fields)
	for i := range fields {
		if fields[i].Name == fieldSetupCode {
			fields[i].Label = string(textSetupCodeLabel)
			fields[i].Help = string(textSetupCodeHelp)
		}
	}
	return fields
}

type passkeySetupData struct {
	*auth.SetupData
}

func (p *passkeySetupData) Schema() []model.Field { return passkeySetupFields() }

func setupErrorText(err error) lang.Text {
	var codeErr setupCodeError
	if errors.As(err, &codeErr) {
		return textSetupFailed
	}
	return textSetupPasskeyFailed
}

// Screen is the passkey entry screen (a view.EntryScreen): the setup form while the server waits for its first
// administrator, the passkey button otherwise. A passkey works at every door, so it is always open.
func Screen(d view.BrowserDeps, done func(view.Entry, bool, error)) {
	fetch.Get(passkey.PathSetup).Send(func(resp *fetch.Response, err error) {
		if err != nil {
			done(view.Entry{}, false, err)
			return
		}
		if resp != nil && resp.Status == 200 && string(resp.Body()) == auth.SetupRequired {
			e, err := setupEntry(d)
			done(e, err == nil, err)
			return
		}
		done(signInEntry(passkeysOf(d)), true, nil)
	})
}

// signInEntry is the passkey button.
func signInEntry(passkeys webauthn.Ceremonies) view.Entry {
	message := NewString("")
	button := Button().
		Class(widget.NameField.Class(widget.PartSubmit).String()).
		Attr("type", "button").
		Text(lang.Translate(textSignInPasskey).String()).
		OnClick(func(Event) {
			go func() {
				if err := signIn(passkeys); err != nil {
					message.Set(lang.Translate(textPasskeyFailed).String())
					return
				}
				Navigate("")
			}()
		})
	return view.Entry{Subtitle: textPasskeySubtitle, Form: button, Message: message}
}

func setupEntry(d view.BrowserDeps) (view.Entry, error) {
	message := NewString("")
	data := &auth.SetupData{}
	f, err := form.New(setupWrapperID, &passkeySetupData{SetupData: data}, d.IDs)
	if err != nil {
		return view.Entry{}, err
	}
	if s, ok := f.Input(fieldSetupCode).(interface{ SetSkipValidation(bool) }); ok {
		s.SetSkipValidation(true)
	}
	f.SubmitLabel(lang.Translate(textCreateAdmin).String())
	f.OnSubmit(func(fd model.Fielder, done func(error)) {
		go func() {
			if err := setup(passkeysOf(d), data.Code, data.Name); err != nil {
				msg := lang.Translate(setupErrorText(err)).String()
				message.Set(msg)
				done(fmt.Err(msg))
				return
			}
			Navigate("")
			done(nil)
		}()
	})
	return view.Entry{Subtitle: textSetupSubtitle, Form: f.Render(), Message: message}, nil
}

var _ view.EntryScreen = Screen
