# Deployment policy

## Bionic5 · Offline migration / Переход при остановленном демоне

**English**

1. Keep the firewall gate closed to new unauthorised traffic. Stop the
   writer and prevent restarts. Save both old packages, unit overrides,
   keys, configuration, history and lock files privately. Upgrade the
   matching server and library together. Verify v1 first.
2. For optional DC2, use live Linux pcap, one CBC/HMAC-SHA256 stanza,
   persistent digests and packet aging. Exclude command execution,
   command cycles, GPG, offline capture, UDP server and NFQUEUE modes.
3. Stop the writer again and refresh the backup. With v1 still selected,
   use `fwknopd --migrate-digest-cache /var/lib/fwknop/digest.cache.dc2`
   only for a fresh destination in a protected persistent directory.
   Keep the writer stopped. Verify the imported count. Select that path
   in `DIGEST_FILE`, set `DIGEST_CACHE_FORMAT v2` and leave
   `ENABLE_DIGEST_EXPIRATION N`. Check the selected history offline with
   `fwknopd --exit-parse-digest-cache`. Startup checks the key binding.
4. Verify the selected systemd unit, SPA, replay rejection and expiry.
   Protect `/etc/fwknop/dc2.required` with the active cache and keys.
   Confirm [recovery](ROLLBACK.md) and clock stability before opting into
   [cleanup](DC2.md). Never send private history or bindings to CI.

**Русский**

1. Сохраните блокировку новых неавторизованных подключений. Остановите
   демон и исключите автозапуск. В закрытом каталоге сохраните оба прежних
   пакета, локальные настройки systemd, ключи, конфигурацию, кеш и файлы
   блокировки. Обновите сервер и библиотеку вместе. Сначала проверьте v1.
2. Для DC2 нужен захват через Linux pcap в реальном времени, одна секция
   CBC/HMAC-SHA256, постоянный кеш и проверка возраста SPA. Исключите
   выполнение команд, CMD_CYCLE, GPG, чтение pcap из файла, режимы
   UDP-сервера и NFQUEUE.
3. Снова остановите демон и обновите резервную копию. При активной настройке
   v1 выполните `fwknopd --migrate-digest-cache /var/lib/fwknop/digest.cache.dc2`.
   Путь должен быть новым, а каталог — постоянным и защищённым. До запуска
   сверьте число записей, укажите новый путь в `DIGEST_FILE`, задайте
   `DIGEST_CACHE_FORMAT v2` и оставьте `ENABLE_DIGEST_EXPIRATION N`.
   Проверьте структуру командой `fwknopd --exit-parse-digest-cache`.
   Привязку к ключам демон проверит при запуске.
4. Проверьте выбор юнита systemd, выдачу доступа, отказ при повторе SPA
   и удаление правила. Защищайте `/etc/fwknop/dc2.required` вместе с кешем
   и ключами. До включения [очистки](DC2.md) проверьте синхронизацию часов
   и [план восстановления](ROLLBACK.md). Не передавайте кеш и привязку в CI.

## Bionic4 archive / Архив Bionic4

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

The packaged unit uses Type=notify, NotifyAccess=main and a 30-second
startup timeout. Retain foreground execution and verify the effective unit
and overrides before starting. Initial READY=1 is submitted by the main
process after PID ownership, replay and firewall initialization, and
selected live capture setup (including the initial TCP listener when
configured for PCAP). No readiness is sent for terminal, test, fuzzing
or offline capture modes. Standalone foreground operation does not
require NOTIFY_SOCKET; legacy daemon startup waits for confirmation.
The notification is not a continuous health guarantee, a reload
confirmation, or proof of successful authorized SPA. Native acceptance
still requires the runtime checks below.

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

## PID process identity (OBS-12)

The legacy PID control commands verify the existing 0600 PID file, its
whole-file POSIX write lock owner, and the Linux procfs process identity
before sending a signal. A mismatched executable inode (including a
replacement during a package upgrade) or unverifiable identity is a
failure, not permission to signal. Keep the PID file and its parent
directories under administrator control. Use the existing service manager
for controlled upgrades and restarts.

The stop command sends one SIGTERM and waits up to four seconds to
confirm termination of the original process; it never sends SIGKILL.
The restart command sends one SIGHUP and does not attest reload success.
Linux 4.15-compatible numeric signaling retains a residual race between
the final identity check and signal delivery.

## Read-only PID status (OBS-13)

The standalone PID status command observes the configured PID file and
verifies the existing lock owner and process identity without acquiring
the PID lock, writing the file, creating directories or sending signals.
An absent or unlocked file is not proof that no daemon exists elsewhere.
Exit 0 confirms a verified instance at observation time; exit 1 denotes
absence or an inability to confirm identity. PID status is not a
firewall or service readiness check. Keep PID file permissions and
ownership unchanged; use the service manager for deployment and recovery.
