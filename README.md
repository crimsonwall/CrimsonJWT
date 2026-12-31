# Crimson JWT

Crimson JWT is a ZAP add-on for extracting, decoding, analysing and testing JSON Web Tokens seen in proxy traffic.

## Features

- Captures JWS and JWE tokens from headers, cookies, query parameters, JSON/form bodies and JSON arrays.
- Overview dashboard with token/user/issuer/algorithm metrics, findings counts, charts and top risky tokens.
- Filterable token table, findings table, claim tree, relationship graph, timeline and detailed token inspector.
- Findings with stable alert types, CWE/WASC metadata and ZAP alerts (deduplicated).
- Token tampering/forging dialog with common JWT attack presets and send-to-Requester.
- Signature verification using an HMAC secret, PEM public key, JWKS URL or OIDC issuer discovery.
- Token comparison dialog, CSV/JSON export, Markdown/HTML report export with optional raw-token redaction.
- Options panel for limits, initiator filtering, persistence, custom token names, session clearing, alerts and wordlist cracking.
- History/Sites context-menu action: **Analyze JWTs in this message**.

## Build

```bash
./gradlew build
```

The add-on archive is written to `build/zapAddOn/bin/`.

## Notes

- Tokens persist to `ZAP_HOME/crimsonjwt/jwt-store.xml` when persistence is enabled. Persistence is on by default. **The tokens are stored as clear text.** On POSIX systems only the current user can read the file. Backups and synced folders still copy it. Disable persistence in Tools → Options → Crimson JWT if tokens should not be written to disk.
- JWKS and OIDC documents are fetched through ZAP, without redirects. Internal addresses are refused unless the URL is in ZAP scope. Safe mode sends nothing. The request carries no ZAP cookies and no user authentication header, and Replacer rules do not apply to it. A TLS client certificate that you set in ZAP still applies. The address check is not tied to the connection, so a host name that changes its address can pass it.
- Enable "Only analyze URLs in ZAP scope" to skip third-party hosts.
- Active tampering actions open requests in ZAP Requester; ZAP's scope and mode controls still apply to what you send.
