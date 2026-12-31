# Security Policy

## Supported versions

This is an alpha preview (`0.1.x`). Security fixes target the latest alpha release
only; there is no long-term support or backport commitment at this stage.

## Reporting a vulnerability

Please **do not open a public Issue** for security defects.

Use the repository's **Security → Report a vulnerability** (GitHub private
vulnerability reporting) to contact the maintainers. Include:

- affected version and deployment mode;
- a minimal reproduction or proof of concept;
- impact and any conditions required;
- relevant logs **with credentials, personal data and customer data removed**.

Never paste real API keys, admin keys, master keys, tenant data, database dumps
or full request logs into an issue, chat or public report. If a secret may have
been exposed, rotate it first.

Response times are best effort during the alpha; no SLA is offered. Please allow
time for a fix and coordinated disclosure before publishing details.

## Security model and safe defaults

- The gateway binds to `127.0.0.1` by default. If you bind to `0.0.0.0` or expose
  a container/LAN service, put it behind TLS, authentication and a firewall.
- The admin key is generated randomly on first start unless explicitly set.
  `GATEWAY_DEV_BYPASS=1` keeps the well-known development admin key and must
  **never** be used in production.
- Protect `admin_key.txt`, `master_key.txt`, `master_key_history.txt`, `.env`,
  databases, backups and exported audit files. Losing the
  master key makes encrypted credentials unrecoverable; leaking it lets an
  attacker decrypt stored credentials.
- Use separate tenant/app/agent credentials and the least privilege required.
  Keep `descriptor pinning`, approval policies and classified controls enabled
  for high-risk tools.
- `/metrics`, `/docs`, `/openapi.json` and `/v1/models` require appropriate
  credentials. `/health` is intentionally public and should expose only health
  metadata.
- Back up the database **and** the master key separately with appropriate access
  control, and rehearse restore before relying on the deployment.

## Known limitations

- `0.1.0-alpha` has not been pen-tested, independently audited or validated
  against production traffic. It is not suitable for regulated, classified or
  safety-critical workloads without an independent review.
- Dependencies are pinned and checked by `pip-audit` in CI, but new advisories
  can appear between releases. Review and update pins before deployment.
- Web UI sessions/history are stored client-side where documented; Redis or
  PostgreSQL persistence, external model providers and MCP servers are the
  deployer's responsibility to secure.
- This is an MIT-licensed open-source gateway: it performs no commercial license
  activation, machine binding or runtime self-termination. The integrity check in
  `gateway/security/integrity.py` runs at most once at startup and only logs an
  advisory warning; it is not an anti-tamper or DRM boundary. Any private
  license-signing material is intentionally not part of this repository and must
  never be committed or shipped in source packages.

## Release checklist (maintainers)

Run `python scripts/check_release.py`, the smoke check, dependency audit and
full test suite before tagging. Publish from a clean clone; never push the local
working directory containing real keys, databases or logs. If a release was
built from a dirty tree, treat exposed secrets as compromised and rotate them.
