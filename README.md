# SecureAuth

A Flask-based authentication demo showcasing JWT access/refresh tokens, TOTP-based MFA (Google Authenticator/Authy compatible), server-side RBAC (admin/manager/user), PBKDF2-SHA256 password hashing, account lockout protection, and JSON audit logging.

## What's included

- **JWT access tokens** (15 min, HS256) + rotating refresh tokens (7 days)
- **TOTP MFA** — RFC 6238, works with Google Authenticator / Authy
- **RBAC** — `admin > manager > user` enforced server-side
- **PBKDF2-SHA256** password hashing (260k iterations, random salt)
- **Account lockout** after 5 failed logins (5-min cooldown)
- **Audit log** — JSON trail of all auth events

## Fixes applied

| # | Issue | Fix |
|---|-------|-----|
| 1 | `SECRET_KEY` regenerated on every restart → "illegal key" / all tokens invalid | Keys now written to `.secret_key` / `.refresh_secret` on first run and reloaded on subsequent starts |
| 2 | Login blocked after registration (MFA not enabled yet) | The backend only issues an MFA challenge when `mfa_enabled=1`. The registration flow now clearly separates "create account" from "enable MFA later" |
| 3 | No QR code for MFA setup | Backend returns `mfa_uri` (`otpauth://` URI). Frontend renders a scannable QR code via qrcode.js (CDN) on both the registration screen and the Profile page |
| 4 | No way to delete users in admin panel | New `DELETE /api/admin/users/<id>` endpoint + Delete button in the UI with confirmation dialog |

## Running locally

```bash
pip install Flask PyJWT
cd backend
python app.py
```

Open http://localhost:5000. Default admin: `admin` / `Admin@12345`

## Notes

- The `.secret_key` and `.refresh_secret` files are generated on first run. **Don't commit them.** In production, set `SECRET_KEY` and `REFRESH_SECRET` as environment variables instead.
- MFA is optional at registration — users can enable it later from Profile & Security.
