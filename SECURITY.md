# Security Policy

## Scope

Oraforge Linux MCP intentionally exposes unrestricted Bash command execution to OAuth-authorized clients. It is an administrative control plane, not a sandbox.

## Critical deployment requirements

- Run only on a server you own or are explicitly authorized to administer.
- The included systemd unit runs as root. This grants every approved client full root control.
- Keep the application listener bound to `127.0.0.1` and expose it only through HTTPS.
- Never expose TCP port 5000 directly to the public internet.
- Use a unique high-entropy OAuth owner passphrase.
- Protect `.env`, the SQLite OAuth database and audit logs with filesystem permissions.
- Do not commit SSH private keys, passwords, OAuth tokens or real environment files.
- Revoke OAuth sessions when a client is no longer trusted.
- Back up the OAuth database securely; deleting it revokes all connected clients.

## SSH key handling

A private key pasted into a chat, issue, terminal transcript or other untrusted location must be treated as compromised. Remove its matching public key from the server's `authorized_keys`, generate a new key pair, and install the new public key. Do not wait until after production deployment to rotate it.

The Linux MCP does not need an SSH private key when it is installed on the Linux host it controls.

## Reporting

Report suspected vulnerabilities privately to the repository maintainer. Do not publish live credentials, private keys, OAuth tokens or sensitive host information in an issue.
