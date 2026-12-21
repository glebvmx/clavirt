# Changes

[Русский](CHANGELOG.ru.md) · [Overview](README.md)

## Unreleased

Added [Terraform provider source](terraform-provider-clavirt/README.md)
and a plan-only example for networking, ALB and Managed PostgreSQL.

The developer command is now `clavirtctl`. Setup and roadmap pages are
available separately in English and Russian.

## v0.1.0-alpha.1

First source preview of the Go executor, SQLite journal, CLI, portal and
libvirt adapter. The example in this tag runs `clavirt` with an authenticated loopback project
and a simulated host. Local binaries report dev. This release includes
no prebuilt binaries, VM images or migration path from operational installs.
