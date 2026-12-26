# Bionic5 · DC2 file cache / Файловый кеш DC2

## Retention / Хранение записей

**English.** Start with [deployment](DEPLOYMENT.md) and read the
[recovery limits](ROLLBACK.md) before enabling cleanup. Let A be the
maximum SPA age in seconds. Retention R must be at least 2A + 1 and the
cleanup interval cannot exceed R. With A = 120, the minimum R is 241 s.
The defaults are 86,400 s and 3,600 s respectively.

Cleanup keeps every imported L entry. A native N entry must be at least
R seconds old and its SPA stamp more than A seconds in the past. The floor
advances to cover removed stamps. Stamps at or below it stay blocked after
restart, even if cleanup is disabled. Monitor both limits (500,000 records
and 64 MiB). A failed append prevents a new grant.

**Русский.** До включения очистки изучите [порядок перехода](DEPLOYMENT.md)
и [ограничения отката](ROLLBACK.md). При максимальном возрасте SPA в A секунд
срок хранения R должен быть не меньше 2A + 1. Интервал очистки не может
превышать R. При A = 120 минимальный срок хранения составляет 241 с.
По умолчанию срок хранения равен 86 400 с, интервал очистки — 3 600 с.

Все записи L из v1 сохраняются. Для удаления записи N должно пройти хотя бы
R секунд с момента записи и строго больше A секунд с момента, указанного
в SPA. Нижняя граница учитывает метки удалённых записей. Демон отклоняет
метки на границе и ниже неё даже после перезапуска или отключения очистки.
Следите за обоими ограничениями — 500 000 записей и 64 МиБ. При ошибке
добавления записи демон не выдаёт новый доступ.

Очистка требует 300 секунд стабильных часов. При maxerror выше 2,5 с она
откладывается. Ошибка состояния часов блокирует выдачу доступа. Контрольные
суммы строк не выявляют подмену целым старым снимком или потерю нескольких
полных записей в конце файла. Идентификатор профиля конфиденциален.

## C10 canonical format

Use ASCII, single spaces, canonical decimal integers, IPv4 dotted decimal,
and one LF after every line. No comments, blank lines or NUL bytes.
Each SHA256 is 64 lowercase hexadecimal digits covering the preceding
bytes on that line, excluding the separating space and LF.

```
FWKNOP-DC2 G F L N PROFILE SHA256
L seq digest proto src sport dst dport created SHA256
N seq digest proto src sport dst dport created stamp SHA256
```

G is the generation. F is NONE or the inclusive rejection floor for SPA
timestamps. The first L+N records form the snapshot, with the indicated
counts in any order. Subsequent records are appends. Sequence numbers
start at one. A legacy record has no SPA timestamp and stays pinned.
A native record includes the SPA timestamp separately from creation time.
Only identical legacy duplicates are allowed. The digest is 43 characters.

PROFILE is lowercase hex SHA-256 over the concatenation of

1. ASCII `fwknop/DC2/CBC/HMAC-SHA256/1` including the terminating NUL
2. encryption and HMAC key lengths, each unsigned 32-bit big endian
3. raw encryption key followed by raw HMAC key

Only a single supported CBC/HMAC-SHA256 stanza is eligible. Keep the
binding confidential. The unbound header variant is for codec tests.
Read-only validation requires a binding but does not load access keys.
Activation checks the actual profile. The synthetic migration vector is
`test/cache-v2/bound.dc2` with keys from `test/check-replay-lifecycle.sh`.

Protect the cache and /etc/fwknop/dc2.required together. Checksums cannot
detect rollback to an older valid snapshot or removal of complete trailing
appends. Export to v1 requires complete history before the floor advances.
Expiration is opt-in. Default retention is 86400 seconds and the interval
is 3600 seconds. Clock checks include 300 seconds of stabilization and a
2500000 microsecond maxerror limit.

## Diagnostics and qualification

Validation and activation errors use static classes and physical line
numbers (zero when not localized). Generation reports include legacy and
native counts. GC counters belong to the running store. Skipped observations
include clock waits and deferrals. Wait messages report state changes.
Elapsed time uses monotonic seconds, with a negative sentinel if unavailable.

Bionic CI checks T17 diagnostics and T21 failure handling in the DC2 suite.
T19 runs parser-only CLI checks on separate Arch builds (file, disabled,
GDBM). T20 is a local storage benchmark. Run
`TMPDIR=/absolute/private/directory bash test/check-replay-bench.sh`
from a configured, statically built file-cache source tree.

For each size a fresh process runs 101 trials with synthetic input.
Each trial opens a recreated file, tests a miss and, when nonempty, a
last-record hit, appends one record and runs compaction. Half of the
original records expire. Empty input gives a no-op collection. Timings
include the storage implementation's sync calls. TSV percentiles use
nearest rank in microseconds. Peak RSS includes fixture memory and is
process-wide. Descriptor deltas are relative to the starting count.
Compare runs on the same filesystem and host. This does not measure
live packet loss, firewall expiry latency or power-loss recovery.

## Bionic5 RC2 package qualification

The Debian version is `2.6.11-0+local.bionic5~rc2`. The package policy
retains the Bionic4 payload layout, native unit and maintainer scripts.
The build checks the extracted daemon against its matching library.
A separate disposable Bionic container with networking disabled installs
the published Build 37 server and runtime library, upgrades both to RC2
and downgrades both using a complete pre-GC export. Development headers
are extracted for comparison. A consumer compiled against Bionic4 runs
at each stage. The old daemon must read both exported entries.

T22 uses synthetic keys and a deterministic storage driver for append
and compaction. The independent post-GC case must refuse v1 export.
The test covers offline conversion before activation. It never removes a
deployment marker or starts services. Live systemd startup, packet capture,
clock synchronization and firewall behavior require separate acceptance.
Check `packages/rc2.status`, `runner/transition.log`,
`runner/transition-inputs.sha256` and `runner/transition.status` together.
