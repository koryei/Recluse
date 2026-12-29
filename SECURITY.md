# Security policy

## Status

`recluse` is early software and has not been adversarially security-reviewed.
Do not run code you do not trust in a sandbox yet.

The host root account is trusted. The guest is not trusted: treat anything
running inside the sandbox as potentially hostile. The host side runs
Firecracker under the official jailer with a dedicated uid/gid, cgroups and
seccomp; guest networking is restricted to outbound web ports and DNS.

## Reporting a vulnerability

Please report security issues privately through GitHub's private vulnerability
reporting:

https://github.com/koryei/Recluse/security/advisories/new

Do not open a public issue for a security problem before a fix is available.
Include:

- a short description of the issue and its impact,
- steps to reproduce it on a current checkout,
- which component is affected (`src/main.rs`, guest agent, networking, setup
  scripts, or test scripts),
- your host and guest details if relevant.

Because this is early software without a security team, response times are
best-effort. We will confirm the report when we can and credit reporters who
want credit.

## In scope

- Escaping the guest or jailer sandbox to the host.
- Guest-to-host or guest-to-guest network access that bypasses the outbound
  firewall.
- Checkpoint or undo corruption that lets a guest affect the host.
- Permission or file-handling bugs in the CLI, finalizer, setup script or test
  scripts.
- Accidental disclosure of host secrets or credentials.

## Out of scope

- Issues that require host root or write access to the `/opt/recluse` assets
  directory; root is trusted.
- Denial of service against the host by a guest you chose to run, unless it
  escapes the configured cgroup or disk limits.
- Bugs in Firecracker, the kernel or the Ubuntu base image. Report those
  upstream.
