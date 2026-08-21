# Authentication Vulnerabilities

## Detect / attack surface
- Login, registration, password reset, "remember me", MFA, OAuth/SSO, JWT sessions.

## Attacks
- Credential stuffing / brute force: no rate limit, no lockout. Username enumeration via different responses/timing for valid vs invalid users ("incorrect password" vs "unknown user"), or via registration/reset.
- SQLi auth bypass: `' OR '1'='1'-- -` in username/password.
- Weak password reset: token predictable/guessable, no expiry, host-header poisoning (`Host: evil` -> reset link points to attacker), token leaked in Referer, reusable token, password reset without knowing the old one.
- MFA bypass: skip the 2FA step by going straight to the post-login URL; brute-force the OTP (no rate limit); reuse/omit the `mfa=1` flag; response manipulation (`success:false`->`true`).
- "Remember me" / session: predictable cookie, offline-crackable token, no invalidation on logout/reset.
- OAuth: missing/weak `state` (CSRF), `redirect_uri` not validated (steal the code), `id_token` accepted without signature check.

## JWT
- `alg:none` accepted -> forge any claims. Weak HMAC secret -> crack (`hashcat -m 16500`) and re-sign. `kid` path traversal / SQLi. `jku`/`x5u` point to attacker key. RS256->HS256 algorithm confusion (sign with the public key as HMAC secret). No `exp` -> token never expires.

## Verify
- Log in as another user / bypass MFA / reset a victim account (use accounts you own) and show the successful authenticated action.
