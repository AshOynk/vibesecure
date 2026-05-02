# VibeSecure

Security scanner for vibe-coded apps. Finds hardcoded secrets, SQL injection, XSS, and OWASP Top 10 vulnerabilities across modern, rapidly-built web projects.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/AshOynk/vibesecure/main/install.sh | bash
```

Requires Node.js 18+.

## Usage

```bash
vibesecure scan .                # Scan current directory
vibesecure scan ./my-project     # Scan a specific path
vibesecure --help                # Show all commands
```

## Output formats

- Console (default)
- JSON: `vibesecure scan . --format json`
- SARIF: `vibesecure scan . --format sarif`

## License

MIT
