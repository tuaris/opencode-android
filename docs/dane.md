# DANE TLSA support

OpenCode Android uses DANE-first TLS validation for HTTPS and secure WebSocket traffic. Plain HTTP
remains allowed only for private networks, as before.

## Behavior

- `DaneTls.install` replaces the OkHttp SSL socket factory and hostname verifier. The trust manager
  looks up TLSA during every TLS handshake, so redirects, pooled clients and new connections cannot
  skip DANE by missing a prefetch call. Prefetching remains an optimization for warming the cache.
- TLSA records are cached per host and port. The cache distinguishes "not looked up" from "looked
  up, empty", honors a clamped RRset TTL, caches negative answers, and single-flights concurrent
  lookups for the same host and port. An expired lookup error serves the last usable records during
  a one-hour stale window and retries no more than every 15 seconds.
- The live resolver uses Android's system resolver through `DnsResolver.rawQuery`, so private DNS
  and the platform resolver cache are preserved. IP-literal hosts skip TLSA lookup.
- Usable TLSA records are authoritative: a DANE match accepts the chain, and no match rejects it.
  With no usable TLSA records, verification falls back to the platform trust manager.
- DANE-EE matches the leaf certificate or its SPKI. DANE-TA uses the matched certificate as a
  trust anchor and validates the path below the anchor with PKIX. DANE-EE skips hostname and
  expiry checks; DANE-TA and PKIX fallback keep the platform hostname check.
- Records with unknown usages, selectors, matching types, wrong digest lengths or empty data are
  skipped. Per usage and selector, SHA-512 outranks SHA-256 and Full records always stay.
- TLSA records are accepted under the queried owner or a CNAME target reached from it; unrelated
  CNAME owners are ignored and owner cycles terminate. SERVFAIL, REFUSED, malformed answers and
  timeouts do not overwrite good cached records.

## Where it lives

| Concern | File |
|---|---|
| TLSA model, parsing, usability and digest agility | `server/src/main/kotlin/ai/opencode/server/dane/DaneTlsaRecord.kt`, `DaneTlsaSet.kt`, `DaneTlsaParser.kt` |
| DNS query and response codec | `server/src/main/kotlin/ai/opencode/server/dane/DaneDnsMessage.kt` |
| Live TLSA resolver | `server/src/main/kotlin/ai/opencode/server/dane/AndroidDaneTlsaResolver.kt` |
| Trust manager, verifier and hostname verifier | `server/src/main/kotlin/ai/opencode/server/dane/DaneTrustManager.kt`, `DaneVerifier.kt`, `DaneHostnameVerifier.kt` |
| OkHttp wiring and TLSA cache | `server/src/main/kotlin/ai/opencode/server/dane/DaneTls.kt`, `DaneTlsaStore.kt` |

## Tests

`server/src/test/kotlin/ai/opencode/server/dane` covers TLSA parsing, digest agility, DNS message
parsing, cache behavior, DANE-EE/DANE-TA matching, and the DANE trust decision against a test
certificate.

Validated on an Ubuntu host with the Android SDK (`scripts/check.sh`) and on an API 36 emulator: a
host publishing DANE-TA TLSA logs a TLSA match and completes the handshake, and a host without TLSA
records falls back to platform trust.
