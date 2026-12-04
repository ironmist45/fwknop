# Deployment policy

## Status

Production deployment is not authorized.

This document defines acceptance requirements.
It is not an executable installation procedure.

## Preconditions

- Authenticated source provenance.
- Successful Bionic build.
- Approved binary package audit.
- Successful clean installation and upgrade tests.
- Successful integration and rollback tests.
- Resolution or explicit acceptance of open risks.
- Verified package and configuration backups.
- Independent administrative access to the target.

## Expected package upgrade

Only the required server-side packages are intended for upgrade:

- fwknop-server
- libfko3

Both packages must use the same backport version.

Existing reverse dependencies must be checked first.

## Preservation requirements

The upgrade must preserve:

- Existing administrator configuration.
- Existing SPA keys.
- Persistent replay digest cache.
- Administrator-managed systemd units.
- Existing firewall architecture.
- Unrelated services and firewall rules.

The package must not silently replace modified conffiles.

## Service lifecycle

The candidate uses dh_installinit --no-scripts.

This suppresses service lifecycle snippets from dh_installinit.

Generated package scripts and scripts belonging to the
previously installed version must still be audited.

Explicit administrator-controlled service stop and start
operations are required during the deployment procedure.

The final procedure must include verification that the protected
service remains inaccessible to unauthorized new connections.

Service status alone is not sufficient to establish readiness.

## Post-upgrade acceptance

- Expected installed package versions.
- Expected runtime library.
- Correct configuration and file permissions.
- Preserved cache and service unit.
- Successful authorized SPA.
- Rejection of invalid and replayed SPA.
- Correct firewall rule expiration.
- No unintended access to protected services.

The final executable deployment runbook will be prepared
only after successful isolated testing.
