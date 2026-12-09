package api

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prezmc/dnserv/internal/auth"
	"github.com/prezmc/dnserv/internal/config"
	"github.com/prezmc/dnserv/internal/filter"
	"github.com/prezmc/dnserv/internal/store"
	"github.com/prezmc/dnserv/internal/usage"
	"rsc.io/qr"
)

// --- setup ---

func (a *API) getSetup(w http.ResponseWriter, r *http.Request) {
	st := a.Store.State()
	// joining: this node joined a cluster and is waiting for its accounts.
	joining := a.Cluster != nil && a.Cluster.Joined() && len(st.Users) == 0
	writeJSON(w, http.StatusOK, map[string]bool{"needed": len(st.Users) == 0, "done": st.SetupDone, "joining": joining, "can_join": a.Cluster != nil})
}

// postSetup creates the first admin. It needs the one-time code from the
// container log, and works only while no user exists.
func (a *API) postSetup(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code, Username, Password string }
	if !readJSON(w, r, &req) {
		return
	}
	if err := a.checkOrigin(r); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	ip := clientIP(r)
	if ok, wait := a.Throttle.Allowed("setup:" + ip); !ok {
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("too many attempts; try again in %s", wait.Round(time.Second)))
		return
	}
	a.setupOnce.Lock()
	defer a.setupOnce.Unlock()
	if a.setupCode == "" || len(a.Store.State().Users) > 0 {
		writeErr(w, http.StatusConflict, "setup is already complete; sign in instead")
		return
	}
	if subtle.ConstantTimeCompare([]byte(auth.NormalizeSetupCode(req.Code)), []byte(auth.NormalizeSetupCode(a.setupCode))) != 1 {
		a.Throttle.Fail("setup:" + ip)
		writeErr(w, http.StatusForbidden, "that setup code doesn't match; check the container log (a restart prints a new one)")
		return
	}
	if err := auth.CheckPasswordStrength(req.Password, req.Username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	id := auth.RandomID(9)
	if _, ok := a.apply(w, store.NewCommand(store.OpUserCreate, "setup", store.UserCreate{ID: id, Username: req.Username, Role: store.RoleAdmin, PasswordHash: hash})); !ok {
		return
	}
	// A new install starts with the weekly usage summary on. The wizard
	// shows it ticked and Settings can turn it off; nothing is sent for
	// the first day (store.UsageGrace).
	// If this fails the install just stays undecided, which sends nothing.
	_, _ = a.Store.Apply(a.stamp(store.NewCommand(store.OpUsageChoice, "setup", store.UsageChoice{Send: true, Schema: usage.Schema, Default: true})))
	a.setupCode = ""
	token, s := a.Sessions.Create(id, auth.StageEnroll, ip, r.UserAgent())
	a.setCookie(w, r, token, auth.PendingTTL)
	writeJSON(w, http.StatusCreated, map[string]any{"stage": s.Stage, "csrf": s.CSRF})
}

// checkSetupCode lets the wizard confirm the code before asking for an
// account. It is throttled like setup itself.
func (a *API) checkSetupCode(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code string }
	if !readJSON(w, r, &req) {
		return
	}
	if err := a.checkOrigin(r); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	key := "setup:" + clientIP(r)
	if ok, wait := a.Throttle.Allowed(key); !ok {
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("too many attempts; try again in %s", wait.Round(time.Second)))
		return
	}
	code := a.SetupCode()
	if code == "" {
		writeErr(w, http.StatusConflict, "setup is already complete; sign in instead")
		return
	}
	if subtle.ConstantTimeCompare([]byte(auth.NormalizeSetupCode(req.Code)), []byte(auth.NormalizeSetupCode(code))) != 1 {
		a.Throttle.Fail(key)
		writeErr(w, http.StatusForbidden, "that setup code doesn't match; check the container log (a restart prints a new one)")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- sign-in ---

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if !readJSON(w, r, &req) {
		return
	}
	if err := a.checkOrigin(r); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	ip := clientIP(r)
	userKey, ipKey := "u:"+strings.ToLower(req.Username), "ip:"+ip
	for _, k := range []string{userKey, ipKey} {
		if ok, wait := a.Throttle.Allowed(k); !ok {
			writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("too many failed sign-ins; try again in %s", wait.Round(time.Second)))
			return
		}
	}
	u := a.Store.State().UserByName(req.Username)
	if u == nil {
		auth.VerifyDummy(req.Password)
	}
	if u == nil || u.Disabled || !auth.VerifyPassword(u.PasswordHash, req.Password) {
		a.Throttle.Fail(userKey)
		a.Throttle.Fail(ipKey)
		writeErr(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	a.Throttle.Succeed(ipKey)
	stage := auth.StageMFA
	if !u.MFAEnrolled() {
		stage = auth.StageEnroll
	}
	token, s := a.Sessions.Create(u.ID, stage, ip, r.UserAgent())
	a.setCookie(w, r, token, auth.PendingTTL)
	writeJSON(w, http.StatusOK, map[string]any{"stage": stage, "csrf": s.CSRF})
}

// mfa accepts an authenticator code or a recovery code.
func (a *API) mfa(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ Code string }
	if !readJSON(w, r, &req) {
		return
	}
	key := "mfa:" + p.User.ID
	if ok, wait := a.Throttle.Allowed(key); !ok {
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("too many wrong codes; try again in %s", wait.Round(time.Second)))
		return
	}
	u := p.User
	ok := false
	if step, valid := auth.VerifyTOTP(u.TOTPSecret, req.Code, a.now()); valid {
		// Recording the step rejects a replay of the same code. When the
		// cluster can't take changes, sign-in still works: this node
		// remembers the step itself.
		_, err := a.Store.Apply(store.NewCommand(store.OpTOTPUsed, u.Username, store.TOTPUsed{ID: u.ID, Step: step}))
		if errors.Is(err, store.ErrUnavailable) {
			ok = a.localStep(u, step)
		} else {
			ok = err == nil
		}
	} else if len(strings.TrimSpace(req.Code)) > 8 {
		h := auth.HashToken(auth.NormalizeRecovery(req.Code))
		_, err := a.Store.Apply(store.NewCommand(store.OpRecoveryUsed, u.Username, store.RecoveryUsed{ID: u.ID, Hash: h}))
		if errors.Is(err, store.ErrUnavailable) {
			// A recovery code must be used up everywhere, which needs
			// the cluster.
			writeErr(w, http.StatusServiceUnavailable, "recovery codes can't be used while this node can't reach the cluster leader; use your authenticator app, or recover the cluster first")
			return
		}
		ok = err == nil
	}
	if !ok {
		a.Throttle.Fail(key)
		writeErr(w, http.StatusUnauthorized, "that code isn't valid")
		return
	}
	a.Throttle.Succeed(key)
	a.Throttle.Succeed("u:" + strings.ToLower(u.Username))
	a.finishSignIn(w, r)
}

// localStep accepts a TOTP step not used before on this node, for sign-in
// while the cluster has no leader.
func (a *API) localStep(u *store.User, step int64) bool {
	a.mfaMu.Lock()
	defer a.mfaMu.Unlock()
	if a.mfaSteps == nil {
		a.mfaSteps = map[string]int64{}
	}
	if step <= u.TOTPLastStep || step <= a.mfaSteps[u.ID] {
		return false
	}
	a.mfaSteps[u.ID] = step
	return true
}

func (a *API) finishSignIn(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie(CookieName)
	token, s, ok := a.Sessions.Promote(c.Value, auth.StageFull)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "session expired; sign in again")
		return
	}
	if u := a.Store.State().Users[s.UserID]; u != nil {
		a.ssoLinkPending(s, u)
	}
	a.setCookie(w, r, token, auth.AbsoluteTTL)
	writeJSON(w, http.StatusOK, map[string]any{"stage": s.Stage, "csrf": s.CSRF})
}

func (a *API) totpBegin(w http.ResponseWriter, r *http.Request, p *Principal) {
	secret := auth.NewTOTPSecret()
	if _, ok := a.apply(w, store.NewCommand(store.OpTOTPBegin, p.User.Username, store.TOTPBegin{ID: p.User.ID, Secret: secret})); !ok {
		return
	}
	u := auth.TOTPURL(secret, p.User.Username, Issuer)
	out := map[string]string{"secret": secret, "otpauth_url": u}
	if code, err := qr.Encode(u, qr.M); err == nil {
		code.Scale = 6
		out["qr_png"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	}
	writeJSON(w, http.StatusOK, out)
}

// totpConfirm finishes enrollment with a code from the app, returns the
// recovery codes (shown once) and completes sign-in.
func (a *API) totpConfirm(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ Code string }
	if !readJSON(w, r, &req) {
		return
	}
	u := p.User
	if u.TOTPPending == "" {
		writeErr(w, http.StatusBadRequest, "start enrollment first")
		return
	}
	step, ok := auth.VerifyTOTP(u.TOTPPending, req.Code, a.now())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "that code doesn't match; check the app's clock and try the next code")
		return
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	if _, ok := a.apply(w, store.NewCommand(store.OpTOTPConfirm, u.Username, store.TOTPConfirm{ID: u.ID, Step: step, RecoveryHashes: hashes})); !ok {
		return
	}
	c, _ := r.Cookie(CookieName)
	token, s, ok := a.Sessions.Promote(c.Value, auth.StageFull)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "session expired; sign in again")
		return
	}
	a.setCookie(w, r, token, auth.AbsoluteTTL)
	writeJSON(w, http.StatusOK, map[string]any{"stage": s.Stage, "csrf": s.CSRF, "recovery_codes": codes})
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		if s := a.Sessions.Get(c.Value); s != nil {
			if err := a.checkCSRF(r, s); err != nil {
				writeErr(w, http.StatusForbidden, err.Error())
				return
			}
		}
		a.Sessions.Delete(c.Value)
	}
	a.setCookie(w, r, "", -time.Second)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	st := a.Store.State()
	if p, _, _ := a.principal(r); p != nil && p.Token != nil {
		writeJSON(w, http.StatusOK, map[string]any{"user": p.User.Public(), "token": p.Token.Name, "perms": p.Token.Perms})
		return
	}
	s, u := a.session(r, st)
	if s == nil {
		writeJSON(w, http.StatusOK, map[string]any{"signed_in": false, "setup_needed": len(st.Users) == 0})
		return
	}
	perms := []string{}
	for _, pm := range store.AllPerms {
		if u.Has(pm) {
			perms = append(perms, pm)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"signed_in": s.Stage == auth.StageFull, "stage": s.Stage, "csrf": s.CSRF, "session_id": s.ID, "user": u.Public(), "perms": perms, "dashboard": u.Dashboard})
}

// setDashboard saves the signed-in user's dashboard card order.
func (a *API) setDashboard(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		Layout []string `json:"layout"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpUserDashboard, p.Actor(), store.UserDashboard{ID: p.User.ID, Layout: req.Layout})); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request, p *Principal) {
	if p.Session == nil {
		writeErr(w, http.StatusForbidden, "API tokens can't change passwords")
		return
	}
	var req struct{ Current, New string }
	if !readJSON(w, r, &req) {
		return
	}
	if !auth.VerifyPassword(p.User.PasswordHash, req.Current) {
		writeErr(w, http.StatusUnauthorized, "current password is wrong")
		return
	}
	if err := auth.CheckPasswordStrength(req.New, p.User.Username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpUserPassword, p.Actor(), store.UserPassword{ID: p.User.ID, PasswordHash: hash})); !ok {
		return
	}
	// Other sessions end; this one gets a fresh token.
	a.Sessions.RevokeUser(p.User.ID, p.Session.ID)
	a.finishSignIn(w, r)
}

// sessionView is a session as listed: never its token hash or CSRF token.
type sessionView struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Stage     string    `json:"stage"`
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"last_seen"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
}

func sessionViews(list []auth.Session) []sessionView {
	out := make([]sessionView, 0, len(list))
	for _, x := range list {
		out = append(out, sessionView{ID: x.ID, UserID: x.UserID, Stage: x.Stage, Created: x.Created, LastSeen: x.LastSeen, IP: x.IP, UserAgent: x.UserAgent})
	}
	return out
}

func (a *API) mySessions(w http.ResponseWriter, r *http.Request, p *Principal) {
	writeJSON(w, http.StatusOK, sessionViews(a.Sessions.List(p.User.ID)))
}

func (a *API) revokeMySession(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !a.Sessions.Revoke(r.PathValue("id"), p.User.ID) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// signOutOthers ends the caller's other sessions on every server. This
// one carries on with a fresh token.
func (a *API) signOutOthers(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "sign sessions out") {
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpUserSignOut, p.Actor(), store.IDOnly{ID: p.User.ID})); !ok {
		return
	}
	a.Sessions.RevokeUser(p.User.ID, p.Session.ID)
	a.finishSignIn(w, r)
}

// signOutUser ends all of a user's sessions on every server (their API
// tokens keep working; revoke those under API tokens).
func (a *API) signOutUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	id := r.PathValue("id")
	if _, ok := a.apply(w, store.NewCommand(store.OpUserSignOut, p.Actor(), store.IDOnly{ID: id})); !ok {
		return
	}
	a.Sessions.RevokeUser(id, "")
	w.WriteHeader(http.StatusNoContent)
}

// --- users ---

func (a *API) listUsers(w http.ResponseWriter, r *http.Request, p *Principal) {
	st := a.Store.State()
	out := make([]store.PublicUser, 0, len(st.Users))
	for _, u := range st.Users {
		out = append(out, u.Public())
	}
	slices.SortFunc(out, func(x, y store.PublicUser) int {
		return strings.Compare(strings.ToLower(x.Username), strings.ToLower(y.Username))
	})
	writeJSON(w, http.StatusOK, out)
}

// createUser adds an account with a temporary password. The new user must
// enroll MFA at first sign-in.
func (a *API) createUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "add users") {
		return
	}
	var req struct {
		Username, Password, Role string
		Perms                    []string
	}
	if !readJSON(w, r, &req) {
		return
	}
	if err := auth.CheckPasswordStrength(req.Password, req.Username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	id := auth.RandomID(9)
	if _, ok := a.apply(w, store.NewCommand(store.OpUserCreate, p.Actor(), store.UserCreate{ID: id, Username: req.Username, Role: req.Role, Perms: req.Perms, PasswordHash: hash})); !ok {
		return
	}
	writeJSON(w, http.StatusCreated, a.Store.State().Users[id].Public())
}

func (a *API) updateUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		Role     *string
		Perms    *[]string
		Disabled *bool
	}
	if !readJSON(w, r, &req) {
		return
	}
	if (req.Role != nil || req.Perms != nil) && !personOnly(w, p, "change roles or permissions") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.apply(w, store.NewCommand(store.OpUserUpdate, p.Actor(), store.UserUpdate{ID: id, Role: req.Role, Perms: req.Perms, Disabled: req.Disabled})); !ok {
		return
	}
	if req.Disabled != nil && *req.Disabled {
		a.Sessions.RevokeUser(id, "")
	}
	writeJSON(w, http.StatusOK, a.Store.State().Users[id].Public())
}

func (a *API) deleteUser(w http.ResponseWriter, r *http.Request, p *Principal) {
	id := r.PathValue("id")
	if _, ok := a.apply(w, store.NewCommand(store.OpUserDelete, p.Actor(), store.IDOnly{ID: id})); !ok {
		return
	}
	a.Sessions.RevokeUser(id, "")
	w.WriteHeader(http.StatusNoContent)
}

// personOnly refuses API tokens for changes that create a way to sign in
// or widen what an account can do: a token must never be turnable into a
// full sign-in. Scripts can still list and disable users.
func personOnly(w http.ResponseWriter, p *Principal, what string) bool {
	if p.Session == nil {
		writeErr(w, http.StatusForbidden, "API tokens can't "+what+"; sign in to do it")
		return false
	}
	return true
}

// setUserPassword lets an admin set a temporary password; the user's
// sessions end.
func (a *API) setUserPassword(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "set passwords") {
		return
	}
	var req struct{ Password string }
	if !readJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	u, ok := a.Store.State().Users[id]
	if !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if err := auth.CheckPasswordStrength(req.Password, u.Username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not hash password")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpUserPassword, p.Actor(), store.UserPassword{ID: id, PasswordHash: hash})); !ok {
		return
	}
	a.Sessions.RevokeUser(id, "")
	w.WriteHeader(http.StatusNoContent)
}

// resetMFA clears a user's second factor (lost phone); they enroll again
// at next sign-in.
func (a *API) resetMFA(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "reset two-factor sign-in") {
		return
	}
	id := r.PathValue("id")
	if _, ok := a.apply(w, store.NewCommand(store.OpMFAReset, p.Actor(), store.IDOnly{ID: id})); !ok {
		return
	}
	a.Sessions.RevokeUser(id, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) allSessions(w http.ResponseWriter, r *http.Request, p *Principal) {
	writeJSON(w, http.StatusOK, sessionViews(a.Sessions.List("")))
}

func (a *API) revokeAnySession(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !a.Sessions.Revoke(r.PathValue("id"), "") {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- API tokens ---

type tokenView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	UserID    string    `json:"user_id"`
	Perms     []string  `json:"perms"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	LastUsed  time.Time `json:"last_used,omitzero"`
	LastAddr  string    `json:"last_addr,omitempty"`
}

func (a *API) listTokens(w http.ResponseWriter, r *http.Request, p *Principal) {
	all := p.Can(store.PermUsers)
	out := []tokenView{}
	for _, t := range a.Store.State().Tokens {
		if all || t.UserID == p.User.ID {
			out = append(out, tokenView{t.ID, t.Name, t.UserID, t.Perms, t.CreatedAt, t.ExpiresAt, t.LastUsed, t.LastAddr})
		}
	}
	slices.SortFunc(out, func(x, y tokenView) int { return x.CreatedAt.Compare(y.CreatedAt) })
	writeJSON(w, http.StatusOK, out)
}

// createToken issues a token limited to perms (which must be a subset of
// the creator's). The secret is shown once.
func (a *API) createToken(w http.ResponseWriter, r *http.Request, p *Principal) {
	if p.Session == nil {
		writeErr(w, http.StatusForbidden, "API tokens can't create tokens")
		return
	}
	var req struct {
		Name        string
		Perms       []string
		ExpiresDays int `json:"expires_days"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Perms) == 0 {
		writeErr(w, http.StatusBadRequest, "choose at least one permission")
		return
	}
	for _, pm := range req.Perms {
		if !p.Can(pm) {
			writeErr(w, http.StatusForbidden, "you can't grant "+pm)
			return
		}
	}
	id, secret := auth.RandomID(9), auth.RandomID(32)
	t := store.Token{ID: id, Name: req.Name, UserID: p.User.ID, Perms: req.Perms, Hash: auth.HashToken(secret)}
	if req.ExpiresDays > 0 {
		t.ExpiresAt = a.now().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour).UTC()
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpTokenCreate, p.Actor(), t)); !ok {
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "token": "dns_" + id + "." + secret, "note": "copy this token now; it won't be shown again"})
}

// updateToken renames a token or changes what it may do. Like making one,
// it needs a person signed in, and the token can't be given anything the
// editor or the token's owner can't do.
func (a *API) updateToken(w http.ResponseWriter, r *http.Request, p *Principal) {
	if p.Session == nil {
		writeErr(w, http.StatusForbidden, "API tokens can't change tokens")
		return
	}
	st := a.Store.State()
	t, ok := st.Tokens[r.PathValue("id")]
	if !ok || (t.UserID != p.User.ID && !p.Can(store.PermUsers)) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	var req struct {
		Name  *string
		Perms *[]string
	}
	if !readJSON(w, r, &req) {
		return
	}
	up := store.TokenUpdate{ID: t.ID, Name: req.Name}
	if req.Perms != nil {
		if len(*req.Perms) == 0 {
			writeErr(w, http.StatusBadRequest, "choose at least one permission")
			return
		}
		owner := st.Users[t.UserID]
		for _, pm := range *req.Perms {
			if !p.Can(pm) || owner == nil || !owner.Has(pm) {
				writeErr(w, http.StatusForbidden, "you can't grant "+pm)
				return
			}
		}
		up.Perms = *req.Perms
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpTokenUpdate, p.Actor(), up)); !ok {
		return
	}
	n := a.Store.State().Tokens[t.ID]
	if n == nil {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, tokenView{n.ID, n.Name, n.UserID, n.Perms, n.CreatedAt, n.ExpiresAt, n.LastUsed, n.LastAddr})
}

func (a *API) revokeToken(w http.ResponseWriter, r *http.Request, p *Principal) {
	id := r.PathValue("id")
	t, ok := a.Store.State().Tokens[id]
	if !ok || (t.UserID != p.User.ID && !p.Can(store.PermUsers)) {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpTokenRevoke, p.Actor(), store.IDOnly{ID: id})); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- settings ---

func (a *API) getSettings(w http.ResponseWriter, r *http.Request, p *Principal) {
	eff := a.Effective()
	writeJSON(w, http.StatusOK, map[string]any{
		"saved":     a.Store.State().Settings, // fields set from the UI
		"effective": eff,
	})
}

// patchSettings saves changed fields after checking the caller may change
// each area and that the result is a valid configuration.
func (a *API) patchSettings(w http.ResponseWriter, r *http.Request, p *Principal) {
	var patch store.Settings
	if !readJSON(w, r, &patch) {
		return
	}
	up, nw, lists, rules := patch.Touches()
	for _, need := range []struct {
		touched bool
		perm    string
	}{{up, store.PermUpstream}, {nw, store.PermNetwork}, {lists, store.PermLists}, {rules, store.PermRules}} {
		if need.touched && !p.Can(need.perm) {
			writeErr(w, http.StatusForbidden, "you don't have permission to change "+need.perm)
			return
		}
	}
	hist := patch.TouchesHistory()
	if hist && !p.Can(store.PermUsers) {
		writeErr(w, http.StatusForbidden, "only admins can change how long query history is kept, turn device reports on, or identify devices by hardware address")
		return
	}
	if !(up || nw || lists || rules || hist) {
		writeErr(w, http.StatusBadRequest, "nothing to change")
		return
	}
	cur := a.Effective().Filtering
	for _, l := range []struct {
		next *[]config.ListConfig
		cur  []config.ListConfig
	}{{patch.Lists, cur.Lists}, {patch.Allowlists, cur.Allowlists}} {
		if l.next == nil {
			continue
		}
		if err := checkListURLs(*l.next, l.cur); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if patch.Rules != nil {
		for _, rule := range *patch.Rules {
			body := rule
			if rest, _, has, err := filter.ClientTargets(rule); has {
				if err != nil {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("rule %q: %v", rule, err))
					return
				}
				body = rest
			}
			if _, ok, _ := filter.ParseLine(body); !ok {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("rule %q isn't supported", rule))
				return
			}
		}
	}
	if patch.BlockedServices != nil {
		ids, err := serviceIDs(*patch.BlockedServices)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		patch.BlockedServices = &ids
	}
	if patch.FlagCountries != nil {
		cc := config.CountryCodes(*patch.FlagCountries)
		if cc == nil {
			cc = []string{}
		}
		patch.FlagCountries = &cc
	}
	if patch.TrustedDomains != nil {
		out := []string{}
		for _, d := range *patch.TrustedDomains {
			d = filter.Normalize(strings.TrimSpace(d))
			if d == "" {
				continue
			}
			if rules, ok, _ := filter.ParseLine(d); !ok || len(rules) != 1 || rules[0].Domain != d {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("trusted domain %q isn't a domain", d))
				return
			}
			out = append(out, d)
		}
		patch.TrustedDomains = &out
	}
	if patch.RiskScoring != nil {
		n := patch.RiskScoring.Normalized()
		patch.RiskScoring = &n
	}
	if patch.Records != nil {
		recs, err := config.NormalizeRecords(*patch.Records)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		patch.Records = &recs
	}
	if patch.ForwardZones != nil {
		zones, err := config.NormalizeForwardZones(*patch.ForwardZones)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		patch.ForwardZones = &zones
	}
	next := a.Store.State().Settings
	next.Merge(patch)
	if err := next.Overlay(a.Base).Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpSettingsUpdate, p.Actor(), patch)); !ok {
		return
	}
	a.getSettings(w, r, p)
}

// checkListURLs allows only web addresses for lists set from the UI or
// API. A file on the server (only possible from the config file) may stay
// where it already is, but none can be added: a list file is read with
// DNServ's own access, so a path would let whoever manages lists probe
// any file in the container.
func checkListURLs(next, cur []config.ListConfig) error {
	for _, l := range next {
		u := strings.TrimSpace(l.URL)
		if isWebURL(u) || slices.ContainsFunc(cur, func(c config.ListConfig) bool { return strings.TrimSpace(c.URL) == u }) {
			continue
		}
		return fmt.Errorf("list %q: use an http:// or https:// address", u)
	}
	return nil
}

func isWebURL(u string) bool {
	l := strings.ToLower(u)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

func (a *API) resetSettings(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ Fields []string }
	if !readJSON(w, r, &req) {
		return
	}
	if !p.Can(store.PermUsers) { // resetting is an admin action
		writeErr(w, http.StatusForbidden, "only admins can reset settings")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpSettingsReset, p.Actor(), store.SettingsReset{Fields: req.Fields})); !ok {
		return
	}
	a.getSettings(w, r, p)
}

// domainAction is the dashboard's one-click block / allow / clear for a
// domain and its subdomains. It edits the custom rules.
func (a *API) domainAction(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ Domain, Action string }
	if !readJSON(w, r, &req) {
		return
	}
	d := filter.Normalize(strings.TrimSpace(req.Domain))
	if rules, ok, _ := filter.ParseLine(d); !ok || len(rules) != 1 || rules[0].Domain != d {
		writeErr(w, http.StatusBadRequest, "not a valid domain")
		return
	}
	block, allow := "||"+d+"^", "@@||"+d+"^"
	cur := a.Effective().Filtering.Rules
	next := slices.DeleteFunc(slices.Clone(cur), func(s string) bool { s = strings.TrimSpace(s); return s == block || s == allow })
	switch req.Action {
	case "block":
		next = append(next, block)
	case "allow":
		next = append(next, allow)
	case "clear":
	default:
		writeErr(w, http.StatusBadRequest, "action must be block, allow or clear")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpSettingsUpdate, p.Actor(), store.Settings{Rules: &next})); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": next})
}

// --- status and audit ---

func (a *API) status(w http.ResponseWriter, r *http.Request, p *Principal) {
	if a.Status == nil {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusOK, a.Status())
}

func (a *API) audit(w http.ResponseWriter, r *http.Request, p *Principal) {
	limit := 200
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		limit = min(v, store.MaxAudit)
	}
	log := a.Store.State().Audit
	out := make([]store.AuditEntry, 0, min(limit, len(log)))
	for i := len(log) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, log[i])
	}
	writeJSON(w, http.StatusOK, out)
}

// sessionWithPassword checks that the caller is a person (not a token)
// who just re-entered their password, for changes to their second factor.
func (a *API) sessionWithPassword(w http.ResponseWriter, r *http.Request, p *Principal, password string) bool {
	if p.Session == nil {
		writeErr(w, http.StatusForbidden, "API tokens can't change sign-in settings")
		return false
	}
	if !auth.VerifyPassword(p.User.PasswordHash, password) {
		writeErr(w, http.StatusUnauthorized, "current password is wrong")
		return false
	}
	return true
}

// newRecoveryCodes replaces the caller's recovery codes.
func (a *API) newRecoveryCodes(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ Password string }
	if !readJSON(w, r, &req) || !a.sessionWithPassword(w, r, p, req.Password) {
		return
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	if _, ok := a.apply(w, store.NewCommand(store.OpRecoveryReset, p.Actor(), store.RecoveryReset{ID: p.User.ID, Hashes: hashes})); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

// replaceTOTPBegin starts moving the caller to a new authenticator. The
// old one keeps working until the new one is confirmed.
func (a *API) replaceTOTPBegin(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ Password string }
	if !readJSON(w, r, &req) || !a.sessionWithPassword(w, r, p, req.Password) {
		return
	}
	a.totpBegin(w, r, p)
}

func (a *API) replaceTOTPConfirm(w http.ResponseWriter, r *http.Request, p *Principal) {
	if p.Session == nil {
		writeErr(w, http.StatusForbidden, "API tokens can't change sign-in settings")
		return
	}
	var req struct{ Code string }
	if !readJSON(w, r, &req) {
		return
	}
	u := p.User
	if u.TOTPPending == "" {
		writeErr(w, http.StatusBadRequest, "start again: no new authenticator is being set up")
		return
	}
	step, ok := auth.VerifyTOTP(u.TOTPPending, req.Code, a.now())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "that code doesn't match; check the app's clock and try the next code")
		return
	}
	codes, hashes := auth.NewRecoveryCodes(10)
	if _, ok := a.apply(w, store.NewCommand(store.OpTOTPConfirm, p.Actor(), store.TOTPConfirm{ID: u.ID, Step: step, RecoveryHashes: hashes})); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func (a *API) updateLists(w http.ResponseWriter, r *http.Request, p *Principal) {
	if a.UpdateLists == nil {
		writeErr(w, http.StatusServiceUnavailable, "list updates aren't available on this node")
		return
	}
	a.UpdateLists()
	w.WriteHeader(http.StatusAccepted)
}

// CacheCleared is one server's answer to "clear the cache".
type CacheCleared struct {
	Server  string `json:"server"`
	Entries int    `json:"entries"`
	Error   string `json:"error,omitempty"`
}

func (a *API) clearCache(w http.ResponseWriter, r *http.Request, p *Principal) {
	if a.ClearCache == nil {
		writeErr(w, http.StatusServiceUnavailable, "the cache can't be cleared on this node")
		return
	}
	out := a.ClearCache(r.Context())
	a.Log.Info("answer cache cleared", "by", p.Actor(), "servers", len(out))
	writeJSON(w, http.StatusOK, map[string]any{"servers": out})
}

// HistoryCleared is one server's result of clearing history.
type HistoryCleared struct {
	Server string `json:"server"`
	Error  string `json:"error,omitempty"`
}

// clearHistory deletes performance stats or all query history on every
// server (admins only) and records it in the audit log.
func (a *API) clearHistory(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct{ What string }
	if !readJSON(w, r, &req) {
		return
	}
	if _, ok := store.HistoryClearWhat[req.What]; !ok {
		writeErr(w, http.StatusBadRequest, `what must be "performance" or "history"`)
		return
	}
	if a.ClearHistory == nil {
		writeErr(w, http.StatusServiceUnavailable, "query history is off on this node")
		return
	}
	out := a.ClearHistory(r.Context(), req.What)
	var done []string
	for _, c := range out {
		if c.Error == "" {
			done = append(done, c.Server)
		}
	}
	a.Log.Info("history cleared", "what", req.What, "by", p.Actor(), "servers", done)
	if len(done) > 0 {
		// The audit record is best effort: the history is gone either way.
		if _, err := a.Store.Apply(a.stamp(store.NewCommand(store.OpHistoryClear, p.Actor(), store.HistoryClear{What: req.What, Servers: done}))); err != nil {
			a.Log.Warn("couldn't add history clearing to the audit log", "err", err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": out})
}
