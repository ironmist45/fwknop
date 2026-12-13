# Deployment policy

## Status

The specific bionic3 two-package deployment completed technical
acceptance on 2026-12-05. See [ACCEPTANCE.md](ACCEPTANCE.md).

This policy is not a universal executable installation procedure.
Other targets require their own configuration review, authorization,
backups and independent access.

## Preconditions

- Source provenance review and explicit disposition of authentication limitations.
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
The package keeps /etc/init.d/fwknop-server for compatibility and leaves
service registration and ordering to the administrator. Build script
1.2.0 checks a path-specific Lintian override for this decision.
The override changes reporting only. It does not unregister an existing
service or change startup settings on an upgraded machine.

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

The isolated two-package upgrade/downgrade and controlled target
upgrade have been completed. The deployment retained local
conffiles, with one intentional MAX_FW_TIMEOUT migration.
The old package lifecycle restart request was blocked during
isolated rollback testing using temporary policy-rc.d.

The target upgrade was administrator-controlled: verified backups,
independent SSH access, controlled dependent service stop/start,
temporary service-start suppression, package and configuration
verification, SPA checks, and cold boot verification. The temporary
policy-rc.d was removed. Local firewall initialization scripts
required a separate compatibility correction (RISK-067).
Do not copy target-specific firewall settings or secrets into
generic deployment instructions.
