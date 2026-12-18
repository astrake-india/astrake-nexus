# Security Rules (`astrake-nexus`)
- Never commit private Ed25519 keys, `.key.enc`, `.pem`, `.p12`, passphrases, or `.env` files.
- `@astrake/nexus-mcp` must strictly block access to `.key.enc`, `.pem`, `.p12`, `.pfx`, and passphrase files.
- `runLicenseDoctor` must fail closed if private key artifacts are detected in a repository.
