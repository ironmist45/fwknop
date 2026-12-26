# Rollback policy

## Bionic5 · Recovery / Восстановление

**English.** Stop the writer, prevent restarts and keep new access closed.
With DC2 active, never fall back to the original v1 file. Before the floor
advances (`F=NONE`), use `fwknopd --export-digest-cache-v1 PATH` with the
active profile and a fresh absolute path in a private directory. Verify
every record with the target reader. Any new write invalidates the export.
Export leaves the deployment marker intact and does not switch formats.

After pruning, direct downgrade is prohibited. Restore the latest verified
complete DC2 history with its matching profile, marker and configuration.
Check freshness against a trusted external checkpoint. If completeness
cannot be established, keep access closed and plan a coordinated change
of keys. Never delete the marker to force startup.

**Русский.** Остановите демон, исключите перезапуск и закройте выдачу
нового доступа. После активации DC2 нельзя возвращать исходный v1.
Пока `F=NONE`, выполните `fwknopd --export-digest-cache-v1 PATH` с текущим
профилем в новый файл по абсолютному пути в закрытом каталоге. Проверьте
все записи целевой версией. Любая новая запись делает экспорт устаревшим.
Экспорт сохраняет маркер активации и не переключает формат.

После удаления записей прямой откат запрещён. Восстановите последнюю
проверенную полную историю DC2 вместе с профилем, маркером и настройками.
Сверьте актуальность с доверенной внешней контрольной точкой. Если полноту
истории подтвердить нельзя, оставьте доступ закрытым и согласуйте смену
ключей. Не удаляйте маркер ради запуска.

## Bionic4 archive / Архив Bionic4

## Status

[Build 37 in Docker](../../TESTING.md#english) passed a controlled rollback to
2.6.9-2. The harness restored retired SysV files with `--force-confmiss`,
blocked the restart request and restored the test configuration. The package
versions below describe that fixture. For another target, keep its actual
prior packages. A rollback to bionic3 remains untested.

**Русский.** В [Docker](../../TESTING.md#русский) проверили откат с Build 37
на 2.6.9-2. Сценарий восстановил файлы SysV с помощью `--force-confmiss`,
заблокировал перезапуск и вернул тестовую конфигурацию. Для другой системы
сохраните именно её предыдущие версии пакетов. Откат на bionic3 не проверяли.

The earlier bionic3 rollback test is recorded in [ACCEPTANCE.md](ACCEPTANCE.md)
(runtime CI run 47454414031).

## Original package versions in the Docker test

- fwknop-server: 2.6.9-2
- libfko3: 2.6.9-2

Authentic copies of the original packages must be available
before any production upgrade is attempted.

## Required backups

- Package version inventory.
- Administrator configuration.
- Administrator-managed service unit.
- Persistent digest cache.
- Firewall state and relevant chain definitions.
- Original binary packages.

Backups containing credentials must be stored securely
outside the public repository.

## Rollback requirements

The service must be stopped before replacing its binaries
and runtime library.

The original server and library packages must be restored
as a consistent version pair.

The rollback must preserve locally modified conffiles.

The newest valid replay cache should be retained whenever
the tested format compatibility permits it.

Restoring an older digest cache blindly can discard replay
history accumulated after the upgrade.

Firewall restoration must not overwrite unrelated changes
made by other services.

The protected service must remain inaccessible to
unauthorized new connections throughout rollback.

## Verification

- Original package versions restored.
- Correct runtime library loaded.
- Existing service configuration preserved.
- Successful authorized SPA.
- Replay protection functional.
- Expired firewall rules removed.
- Unrelated services remain operational.

## Test requirements

An isolated Bionic environment must demonstrate:

    Original installation
    Upgrade to the backport
    Functional verification
    Downgrade to the original packages
    Functional verification
    Re-upgrade to the backport

The Build 37 Docker run ended after rollback. It did not include another
upgrade or a production deployment. Retain the original package pair and
protected configuration backups. Do not automatically restore an
old cache or an entire saved firewall ruleset.
