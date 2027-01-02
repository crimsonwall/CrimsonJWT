# Changelog

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.
- Test results are published on the ZAP event bus, for example for Crimson Assist.

### Fixed

- With "clear on session change" on, a save, "Save as" or a snapshot keeps the stored tokens.
- A token that arrives during a save of the token store is saved by the next run.
- An unload leaves no event publisher behind.
- A failed view update goes to the ZAP log, not to the error output.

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
