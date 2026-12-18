# Security Policy

## Private Key Custody
- Offline Ed25519 private signing keys MUST NEVER enter source repositories or packages.
- Only public verification keys (`publicKeyHex`) are stored in `astrake.product.json` or compiled source constants.
- `@astrake/nexus-mcp` enforces path-level blocking on `.key.enc`, `.pem`, `.p12`, `.pfx`, and passphrase files.

## Reporting Vulnerabilities
Email security@astrake.com or office@astrake.com. Do not open public issues for security vulnerabilities.
