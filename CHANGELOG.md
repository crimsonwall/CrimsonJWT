# Changelog

## Unreleased

### Fixed

- A token that a request carries raises alerts again. Such tokens raised no alert before.
- The repository no longer tracks the runtime token store.

## [1.0.1] - 2026-12-30

### Fixed

- ZAP alerts are raised. ZAP rejected every alert reference, so no alert appeared.
- JWKS and OIDC documents are fetched through ZAP. Internal addresses, Safe mode and Protected mode are checked.
- The token store file can be read only by the current user. The clear-text storage is documented.
- A cracked HMAC secret is shown in the alert evidence only.
- Alerts for a relative request line now have the host in the URI.

### Added

- Option "Only analyze URLs in ZAP scope" (off by default).
