# HTTP Request Smuggling (+ related header/cache attacks)

## Concept
- A front-end and back-end disagree on where a request ends because `Content-Length` (CL) and `Transfer-Encoding` (TE) conflict. The leftover bytes prefix the NEXT request -> smuggling.

## Detect (timing-based, safest)
- CL.TE: front uses CL, back uses TE. Send a request whose TE body is incomplete so the back-end hangs waiting for more bytes:
  ```
  POST / HTTP/1.1
  Host: x
  Content-Length: 4
  Transfer-Encoding: chunked

  1
  A
  X
  ```
  A vulnerable back-end blocks (compare timing to a well-formed control with `Connection: close`; the hang is smuggling-specific, not keep-alive).
- TE.CL: reverse (CL=6, `0\r\n\r\nX`).
- TE.TE: obfuscate one TE header so only one server honors it: `Transfer-Encoding: chunked` + `Transfer-Encoding: xchunked`, `Transfer-Encoding:\tchunked`, ` Transfer-Encoding : chunked`.

## Exploit
- Prefix a victim's request to capture their headers/cookies, bypass front-end auth/WAF, poison the web cache, or hijack responses. Confirm by smuggling a request that makes the NEXT unrelated request return your injected content.

## Related (same recon)
- Host-header injection: poisoned `Host`/`X-Forwarded-Host` reflected in a password-reset link or a cached response -> account takeover / cache poisoning.
- Web cache poisoning: an UNKEYED input (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Original-URL`) reflected into a CACHEABLE response (X-Cache/Age present) -> serve the poisoned page to every user.

## Verify
- A pipelined follow-up request returns smuggled/injected content, or a poisoned cache entry is served back. Requires raw-socket control (nc/openssl); TLS needs a TLS-aware client.
