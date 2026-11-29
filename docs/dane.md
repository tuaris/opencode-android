# DANE TLSA support

OpenCode Android uses DANE-first TLS validation for HTTPS OpenCode servers. Plain HTTP remains
allowed only for private networks, as before.

## Behavior

- For every HTTPS request, the app resolves the server's TLSA RRset for
  `_<port>._tcp.<host>` and keeps it for a short time.
- Android has no TLSA lookup API, so the live resolver sends a minimal DNS query over the active
  network's DNS servers, with TCP fallback when the UDP answer is truncated.
- If usable TLSA records exist, the certificate chain must match one. DANE-EE matches the leaf
  certificate or its SPKI. DANE-TA uses the matched certificate as a trust anchor and validates
  the path with PKIX.
- If no usable TLSA records exist, verification falls back to the platform trust manager. Hostname
  verification stays with OkHttp.
- Records with unknown usages, selectors, matching types, wrong digest lengths or empty data are
  skipped. Per usage and selector, SHA-512 outranks SHA-256 and Full records always stay.

## Where it lives

| Concern | File |
|---|---|
| TLSA model, parsing, usability and digest agility | `server/src/main/kotlin/ai/opencode/server/dane/DaneTlsaRecord.kt`, `DaneTlsaSet.kt`, `DaneTlsaParser.kt` |
| DNS query and response codec | `server/src/main/kotlin/ai/opencode/server/dane/DaneDnsMessage.kt` |
| Live TLSA resolver | `server/src/main/kotlin/ai/opencode/server/dane/AndroidDaneTlsaResolver.kt` |
| Trust manager and verifier | `server/src/main/kotlin/ai/opencode/server/dane/DaneTrustManager.kt`, `DaneVerifier.kt` |
| OkHttp wiring and TLSA prefetch | `server/src/main/kotlin/ai/opencode/server/dane/DaneTls.kt` |

## Tests

`server/src/test/kotlin/ai/opencode/server/dane` covers TLSA parsing, digest agility, DNS message
parsing and DANE-EE/DANE-TA matching against a test certificate.

Android builds and instrumented TLS tests still need the Linux SDK host from plan decision D-A1.
