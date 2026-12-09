# Signing in, two-factor and passkeys

Every account signs in with a password plus a second step. There's no way
to turn the second step off. This page covers how that works, how passkeys
fit in when you have more than one server, and how to get back in if you're
locked out.

## The first sign-in

The setup wizard creates the first admin. Other people get an account from
an admin under **Users**. At their first sign-in, each person:

1. Enters their username and password.
2. Scans a QR code with an authenticator app (1Password, Bitwarden, Google
   or Microsoft Authenticator, Authy and so on) and types a code from it.
3. Saves ten recovery codes. Each one works once, in place of an
   authenticator code. Keep them somewhere other than the phone.

After that, signing in is a password plus a 6-digit code from the app, or a
passkey (below).

Accounts are shared by every server in the cluster. A user, password or
second step you change on one server applies to all of them within about a
second.

## Passkeys

A passkey lets you sign in with Face ID, Touch ID, Windows Hello, a device
PIN, a phone or a security key. You can use it on its own, or after your
password in place of the 6-digit code. Your authenticator app and recovery
codes keep working as a backup.

### Before you start

Browsers only allow passkeys when the dashboard:

- uses HTTPS with a certificate the browser trusts, and
- is opened by a name, such as `https://dns1.example.com`, never by an IP
  address.

So set up [Dashboard HTTPS](https.md) first. Let's Encrypt (built in) is
the easiest way to get a trusted certificate. Then make each name work at
home under **Local names** (for example `dns1.example.com` pointing at
`192.168.1.10`).

### Adding a passkey

1. Open the dashboard by its name, for example `https://dns1.example.com`.
2. Go to **Your account > Passkeys > Add a passkey**.
3. Give it a name (for example "MacBook"), enter your password and choose
   **Continue**.
4. Approve the prompt from your browser or device.

| | |
|---|---|
| <img src="images/setup/passkey-add.webp" alt="Add a passkey dialog" width="380"> | <img src="images/setup/signin-passkey.webp" alt="Sign in with a passkey" width="300"> |

Next time, choose **Sign in with a passkey** on the sign-in page.

### With more than one server

A passkey works only on the exact server name it was made on. A passkey made
at `dns1.example.com` doesn't work at `dns2.example.com`, and no other
website under `example.com` can ask for it.

So add one passkey on each server: follow the steps above at
`https://dns1.example.com`, then again at `https://dns2.example.com`. Each
works even while the other server is down. Your account's Passkeys list
shows them all, with the server each one works on.

<img src="images/setup/passkey-list.webp" alt="The Passkeys list, showing the server each passkey works on" width="700">

If your passkeys sync (iCloud Keychain, Google Password Manager, 1Password
and similar), each one is on your other devices too, so you only add one per
server, not one per device.

### Passkeys from older versions

Versions released before 14 November 2026 made each passkey for the whole domain (for
example `example.com`). Those still sign in, but any site under that domain
could ask for them. To replace one:

1. In **Your account > Passkeys**, remove the one whose "Works on" column
   shows the whole domain.
2. Delete it from where your device keeps passkeys too: the Passwords app
   on a Mac, iPhone or iPad; Google Password Manager; or your password
   manager. Search for the domain name.
3. Add a new passkey on each server.

## Single sign-on (Google, Microsoft, Authentik and others)

People can sign in with an OpenID Connect provider: Google, Microsoft
Entra ID, Authentik, Keycloak, Okta, Zitadel, Pocket ID and the like.
Set it up under **Users > Single sign-on** (admins only):

1. Register DNServ with the provider as a web application. Use the
   redirect address the card shows, which is your dashboard's address
   followed by `/api/v1/auth/sso/callback`. Open the dashboard at the
   address people will use (its name, over HTTPS) before you copy it.
2. Enter the provider's **issuer address**, the **client ID** and the
   **client secret** it gives you, and press **Test**.
   - Google: `https://accounts.google.com`.
   - Microsoft: `https://login.microsoftonline.com/<tenant id>/v2.0`. Use
     your own tenant ID, not `common`, so only your organization's
     accounts are accepted.
   - Authentik: `https://<host>/application/o/<app slug>/`.
3. Press **Turn on**. The sign-in page gets a **Sign in with …** button.
   Passwords keep working, so you can't lock yourself out.

**Who can sign in.** A provider account signs in as the DNServ user whose
username is its email address, if the provider says that address is
verified, or its username at the provider (Microsoft's
`preferred_username`). Many providers let people change that username
themselves, so a match by username alone counts only after the person
also passes DNServ's own two-factor step once, even when the provider is
trusted for two-factor below; an account that hasn't set up two-factor
yet signs in with its password first. After the first sign-in the two
stay linked by the provider's own account ID, so a later change of email
doesn't matter, and another account claiming the same name can't take
over. The Users page marks linked users **SSO**. **Unlink SSO** removes
the link.

To let people in without adding them first, turn on **Add new people as
viewers** and list the email domains they may come from. New accounts are
viewers. An admin can change their role afterwards.

**Two-factor.** By default DNServ still asks for its own code (or a
passkey) after the provider, and people without one set it up then. If the
provider already requires two-factor sign-in, tick **The provider already
requires two-factor sign-in** to skip DNServ's step for these sign-ins.
Turning that off later ends every session that skipped it.

Sign-in uses the authorization code flow with PKCE and a nonce. The client
secret is kept with the user accounts, never shown again, and left out of
the audit log. Changing the issuer address clears it, so enter it again.
Only a person signed in to the dashboard can change single sign-on, not
an API token.

## On your phone or tablet's home screen

The dashboard installs as a web app, so it opens full screen from its own
icon with no browser bar.

- **iPhone or iPad:** open the dashboard in Safari, tap Share, then
  **Add to Home Screen**.
- **Android:** open it in Chrome, open the menu, then **Add to Home screen**
  (or **Install app**).

The home screen app keeps its own sign-in, separate from the browser, so
you sign in once more the first time you open it. Each server is its own
app: add both if you want either to hand. Passkeys work in the app the same
way as in the browser (they need HTTPS and the server's name, see above).

The dashboard lays itself out for the screen it's on: one column on a
phone, two side by side on a folded-out foldable such as iPhone Duo or a
phone on its side, and the side menu moves to a top bar on a tablet held
upright so the cards get the whole width.

## Signed-in sessions and API tokens

**Your account** lists the browsers signed in to your account, and you can
sign any of them out. That list is per server, because each server keeps its
own sign-ins. **Sign out everywhere else** ends your other sessions on every
server at once, and an admin can sign another user out everywhere from the
**Users** page. Changing your password signs out your other sessions, and so
does an admin resetting your 2FA. API tokens are separate: remove them under
**API tokens**.

Scripts use API tokens instead of signing in. Create one under **Your
account > API tokens**. You pick which of your permissions each token gets,
and you can remove it any time. See the [Admin API](api.md).

## Locked out

| What happened | What to do |
|---|---|
| Wrong password, many times | Wait. After several wrong tries sign-in stops for a few minutes and says "too many failed sign-ins" |
| New phone, no authenticator app | Sign in with a passkey or a recovery code, then **Your account > Two-factor sign-in > Move to a new phone or app** |
| Lost the second step entirely | Ask another admin to choose **Reset 2FA** for you under **Users**. You set it up again at the next sign-in. This also removes your passkeys |
| Forgot your password | Ask another admin to set a new one under **Users** |
| The only admin, and locked out | Run the recovery command below on one server |
| A certificate problem keeps the page from loading | See [Locked out](https.md#locked-out) in the HTTPS guide |

### Recovery command

In the folder with your `docker-compose.yml`, replace `USERNAME` with the
account's username:

```bash
docker compose stop
docker compose run --rm dnserv -reset-mfa USERNAME -reset-password
docker compose start
```

It prints a temporary password. Sign in with it, set up the authenticator
app again, and change the password. Leave out `-reset-password` to keep the
current password and only clear the second step. The reset is recorded in
the audit log. In a cluster, the other servers need to be running for the
reset to apply.

[Back to the README](../README.md)
