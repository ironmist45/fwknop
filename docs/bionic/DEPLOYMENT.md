# Deployment policy

## Status

Bionic4 Build 37 was published on 19 December 2026. The [Docker run](../../TESTING.md#english)
covered the stock 2.6.9-2 upgrade. Review the installed version, local unit
and recovery plan before deploying. The [production run](../../TESTING.md#production-acceptance)
covered a direct Bionic3 upgrade on one server with a local systemd 237
unit. Keep both prior packages for recovery.

**Русский.** Bionic4 опубликован 19 декабря 2026 года. В Docker проверяли
обновление со штатной версии 2.6.9-2. На одном сервере с локальным юнитом
systemd 237 [проверили переход с Bionic3](../../TESTING.md#эксплуатационная-приёмка).
Перед установкой проверьте текущую версию, локальный юнит и план
восстановления. Сохраните оба прежних пакета для отката.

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

Bionic4 ships only `/lib/systemd/system/fwknop-server.service` for systemd 237.
Compat 10 installs it through `dh_installinit --no-scripts`. Empty overrides
skip `dh_systemd_enable` and `dh_systemd_start`. The new package performs
no automatic enable, disable, start, stop or restart. Keep the existing
local unit under /etc and all drop-ins. A full local unit takes precedence.

Before upgrading, back up both /etc/init.d/fwknop-server and
/etc/default/fwknop-server if present, including any previous .dpkg-bak
copies. Review local ordering, SysV boot links and overrides. Stop the old
service explicitly before replacing the packages. A generated SysV unit
does not transfer its boot policy to the native unit automatically.
The migration also covers earlier builds at the same bionic4 version.
dpkg-maintscript-helper retires unchanged files and keeps edits under
.dpkg-bak on successful configuration. Purge can remove these backups.
On an aborted unpack verify restoration before retrying.

Review the new unit and any local overrides before startup. START_DAEMON
has no effect. Reconcile boot enablement explicitly. Translate DAEMON_ARGS
to a reviewed systemd drop-in if needed, clearing ExecStart before replacing
it and retaining foreground operation. Never source legacy shell settings
as part of the migration. Reload systemd after the transaction, check
FragmentPath, DropInPaths and enablement, then verify the effective command.
Stop the daemon before removal and review local unit files and boot links
separately. A rollback requires the previous packages and saved settings.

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
