# Security Policy

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities in Vanta Guard.

Report security issues privately through GitHub Security Advisories on `smfworks/vanta-guard`. Include:

- A description of the vulnerability and the affected crate or transport
- Minimal reproduction steps
- Any suggested mitigation or fix

We aim to acknowledge reports within 48 hours and to provide a remediation plan or fix promptly.

## Security Design Principles

- **Fail closed:** The default prompt backend denies. Invalid requests, unavailable prompts, timeouts, and internal prompt errors all result in `DENY`. A halted guard returns `ABORT_TASK`.
- **Loopback only:** The HTTP daemon refuses non-loopback bind addresses and non-loopback peers. RPC calls need a bearer token checked in constant time.
- **Local socket permissions:** The Unix socket and audit database are owner-only (`0600`) on Unix.
- **Tamper evidence:** Audit entries are chained with SHA-256. Verification reports the first sequence number that fails.
- **No token disclosure:** Health and status responses never include the bearer token.
