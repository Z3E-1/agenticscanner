# Broken Access Control & IDOR

## Detect
- IDOR: any object reference in a URL/param/body/cookie (`id=123`, `/account/123`, `uuid`, `filename`, `?user=`). Change it to another value (123 -> 124, your id -> victim id) and see if you get someone else's data/action. Also try predictable/enumerable ids, and leaked ids from other responses.
- Vertical (privilege) escalation: access admin-only endpoints as a low-priv user — `/admin`, `/admin/deleteUser`, hidden menu items, functions gated only by the UI. Try the admin request captured from an admin account, replayed with your session.
- Horizontal: act on another user's resource at the same privilege level.
- Method/route tricks: `GET` a `POST`-only admin action, add `/`, `..;/`, `%2e`, case (`/ADMIN`), `X-Original-URL: /admin`, `X-Rewrite-URL`, `X-Forwarded-For`/`X-Custom-IP-Authorization`.
- Mass assignment: add `role=admin`, `isAdmin=true`, `verified=1` to a profile-update body.

## Exploit / prove
- Read or modify a DIFFERENT user's object (with a second test account you control), or reach an admin function as a non-admin. The proof is: response returns victim/admin data or the privileged action succeeds. Never test against real third-party users — use two accounts you own.

## Multi-role method
- Create 2 accounts (low + high). Capture every request as the HIGH user. Replay each with the LOW user's session/cookies. Any 200 with privileged data = broken access control. Automate with Autorize-style differential.

## Verify
- Show the exact request (changed id / stripped role) and the response proving cross-user/cross-privilege access.
