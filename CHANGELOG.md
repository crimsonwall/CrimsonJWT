# Changelog

## [1.0.2] - 2026-12-31

### Fixed

- The empty view texts show as formatted text, not as HTML source.
- The options page fits the options window. The fields are no longer very small.
- A token that a request carries raises alerts again. Such tokens raised no alert before.
- The repository no longer tracks the runtime token store.
- The JWKS and OIDC fetch sends no ZAP cookies and no user authentication header.
- The fetch no longer goes through HTTP sender listeners. Replacer rules do not apply to it.
- A very large JWKS or OIDC document does not fill the memory.
- ZAP limits access to an old token store at start, also when persistence is off.

## [1.0.1] - 2026-12-30

### Fixed

- ZAP alerts are raised. ZAP rejected every alert reference, so no alert appeared.
- JWKS and OIDC documents are fetched through ZAP. Internal addresses, Safe mode and Protected mode are checked.
- The token store file can be read only by the current user. The clear-text storage is documented.
- A cracked HMAC secret is shown in the alert evidence only.
- Alerts for a relative request line now have the host in the URI.

### Added

- Option "Only analyze URLs in ZAP scope" (off by default).
