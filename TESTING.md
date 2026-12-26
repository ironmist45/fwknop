# Bionic5 / Bionic4 · Functional tests / Функциональные испытания

[English](#english) · [Русский](#русский) · [Data / Данные](#evidence) · [README](README.md)

## English

### Bionic5 product code freeze · 21 December 2026

B5-05.12 closed the review of C01–C14 and T01–T24 for the qualified
[Build 51](docs/bionic/PROVENANCE.md) profile. Results apply to RC2 on
amd64. The final Debian files require a separate build and verification.

- Build and Docker tests covered 38,688 retention cases, ABI compatibility,
  v1 rollback before pruning, DC2 activation and replay rejection.
- The offline Ubuntu 18.04.6 VM (kernel 4.15.0-263, systemd 237) retained
  both imported entries. The first idle collection advanced the floor
  after 301.55 s with 241 s retention. Restart and cold boot preserved it.
- Two grants 1,200 s apart overlapped for 600 s. When the cache became
  unavailable, new grants stopped and existing rules still expired.
  Recovery used a controlled restart. A killed daemon can leave a live rule
  behind until startup cleanup runs.
- T13 simulated loss of unflushed virtual disk writes. The daemon refused
  a damaged tail. In T22, detecting an older valid snapshot required an external
  checkpoint. This test does not certify physical storage hardware.
- The Arch capture trial received 9,600 of 9,600 packets. Synthetic
  compaction p99 was 13.727 ms at 118 records and 489.464 ms at 100,000.
  These measurements do not predict latency on a busy server.

Autopkgtest was not run. Production acceptance below covers Bionic4 only.

### Bionic4 archive

**[Bionic4 release][release] · 19 December 2026.** [Build 37][build] at
[`4c24e32b3a47`][source] supplied all five published packages. Their SHA-256
digests matched the [runtime test manifest][runtime] before publication.
See [artifact provenance](docs/bionic/PROVENANCE.md#bionic4).

### Build 37 in Docker

- The test upgraded `fwknop-server` and `libfko3` from `2.6.9-2` and rolled them
  back together. The client ran from an extracted package. The test checked the
  packaged unit and removal of the two unmodified SysV files.
- The harness added `MAX_FW_TIMEOUT 1800` to the preserved test configuration.
  On rollback it used `--force-confmiss` for the retired files, blocked the stock
  restart via `policy-rc.d` and restored the original `access.conf`.
- Both versions rejected replayed packets from the other version. A fresh valid
  request opened TCP/443 on loopback. The run checked 1,800-second expiry
  timestamps without waiting for the rules to expire.

The Docker test started the daemon directly. The release did not undergo
a final Bionic VM run.

### Production acceptance

On 19 December 2026, one Ubuntu 18.04.6 LTS amd64 server passed a direct
upgrade of `fwknop-server` and `libfko3` from Bionic3 to Bionic4 Build 37.
The installed binaries matched the release packages. Configuration files,
keys and the local systemd unit retained their checksums. The package
removed the obsolete SysV files. The administrator restarted the services
under systemd 237 with iptables 1.6.1.

An Arch Linux client built from the same commit sent two UDP SPA requests
for TCP access. The server granted 1,800 seconds per request.

| Observation | Result |
|---|---|
| Automatic renewal | 1,205 seconds after the initial grant, with 595 seconds left |
| File-backed digest cache | 113 to 114 distinct entries, both request digests retained, mode `0600` |
| Rule expiry | The daemon logged removal at the expiry second. The next poll confirmed removal 9 seconds later. |
| Continued access | The renewed rule remained in place and counted traffic. |
| Service continuity | The daemon and application kept their PIDs throughout observation. |

After a manual reboot, systemd started Build 37 with the same local unit.
The cache contained 117 distinct entries, 116 dated before boot and one
after boot. No malformed entries were found. The daemon granted access
for another 1,800 seconds after a fresh SPA request. The new TCP rule
counted 19 packets by the time of inspection.

This run used the local unit. The packaged unit, a downgrade to Bionic3
and active replay rejection on this host remain outside this result.
The replay test above ran in Docker.

### Earlier VM tests

**6E.15D · 13 December 2026.** Server Build 24 and the installed client
(Build 21 according to the maintainer) worked together in an Ubuntu 18.04.6
LTS amd64 VM under QEMU/KVM. Eight criteria passed, three passed with
limitations and one remains partial. This checkpoint closes the review
of the recorded trials. On that date, the branch still carried the Release Candidate label.

[Requirements](#requirements) · [Builds and measurements](#evidence) · [Archives](#archives)

### What worked

- **Client.** The unprivileged client identified itself as fwknop 2.6.11,
  FKO protocol 3.0.0. In the first positive trial (6E.7D.3) one invocation
  returned 0 with no automatic retries. The server stayed up and the IPv4
  ruleset gained exactly one matching rule. Existing rules kept their order.
  Client exit status alone was insufficient to establish this result.
- **Server.** Build 24 entered its event loop, handled SIGTERM and exited
  with status 0. Under the 30-minute runtime limit, systemd recorded
  `Result=timeout` for the unit. An explicit stop in a separate run completed
  successfully. On restart the daemon updated the retained PID file and held
  the write lock. After shutdown no lock or open descriptor was observed.
- **Rule lifetime.** In all three timed trials the temporary rule disappeared
  while the daemon was running. The active baseline then remained stable for
  at least three seconds. [Timing data](#evidence) give bounds on removal.
- **Digest cache.** In 6E.8 and 6E.9 the file grew from 66 to 156 bytes.
  In 6E.9 the original bytes remained at the beginning of the file. All five
  later snapshots matched the post-request contents byte for byte, including
  after expiry, stop, restart and final shutdown. The inode and mode `0600`
  stayed the same. Replay rejection was outside this test.
- **Diagnostics.** R2 recorded 13 journal entries, including two expected
  systemd timeout warnings. The separate 6E.10 run produced 12 foreground
  lines. The checks found no duplicate lines, warning markers, exact matches
  to the test keys or signs of truncation. The retained report contains
  classifications and sizes. The original foreground text was discarded.

### How to interpret the results

The first positive trial used a temporary daemon (R3) in a separate network
namespace with loopback only. R2 ran in the parent namespace. Its journal
documents its own lifetime. R3 began with an empty IPv4 export and ended with
the initialized filter table, three built-in chains and no rules. This matched
the initialized reference. The initial and final exports differed. The parent
IPv4 and IPv6 snapshots matched their references at the observation points.

The timed trials used fresh lab keys, loopback UDP port 62201, a request for
TCP port 443 and a server timeout of 30 seconds. They measured rule changes.
They did not measure a TCP connection, external reachability, end-to-end
latency or the number of packets on the wire. The 382 samples came from
three runs with different objectives. Stage 6E.11 reanalysed those runs.

**B4-OBS-EXP-01 · Closed with documented limitations on 13 December 2026
(6E.14B).** For bionic4 we accept a nominal timeout in whole seconds.
The server reads the clock before inserting the rule and adds the effective
timeout to that whole-second timestamp. The marker determines when the
rule becomes eligible for removal. The actual removal time also depends
on when the daemon checks the rule and completes the operation.

Two of the three measured upper bounds were below 30 seconds. No removal
interval lay entirely before its marker. These trials establish neither a
minimum nor a maximum lifetime from insertion. The source review found
the same timing logic in Builds 24 and 28. The measurements are from
Build 24. No runtime change was required.

### Stability and resource use

In 6E.12 the daemon ran idle for one hour. RSS reached 4,548 KiB by the
five-minute observation and stayed there at subsequent five-minute checks.
In 6E.12B the client completed 420 cycles in seven hours. The cache grew by
90 bytes per cycle, from 66 to 37,866 bytes. RSS rose from 4,648 KiB at
minute 15 to 4,736 KiB at the end. This run does not establish the cause
of that increase or predict longer-term memory use.

**6E.12B · REVIEW → PASS AFTER REVIEW.** The test worker returned 1 after
observing one zombie child in sample 640 at 6,400 seconds. The daemon
exited normally with status 0. Both adjacent samples and the last 30 were
clear. No accumulation was observed. The ten-second samples did not track
individual child PIDs or establish the exact duration. Stages 6E.12C–D
retained the original result and recorded the review.

### Scope of the decision

The [matrix](#requirements) uses the criteria reconstructed in 6E.15A.
The foreign-state trial (6E.15C.3) covered startup, ten seconds of steady
operation and shutdown with three control chains and eight rules. No client
ran. The review used the VM console report and recorded manifest hash.
The VM files were not reverified on Arch.

For GAP-01, historical M06 R3 evidence showed 200 matching before/after
table pairs. Of 92 intermediate snapshots, 38 differed from the initial
state. The other 108 were unavailable. Final equality cannot establish
which cleanup steps the daemon performed independently. Later source
changes also limit transfer of those results to Build 24.

The PID file and digest cache observations (`B4-OBS-PID-01` and
`B4-OBS-DIGEST-01`) are closed. The client created its initial files
during a version check. We closed `OBS-6E-02` after correcting the test
assumption. The original harness exit code of 1 remains on record.

### Earlier CI runs

[Build 32](https://github.com/ironmist45/fwknop/actions/runs/49135203711)
passed CI with build script 1.2.1 and three documented Lintian overrides.
The server, client, common and library sources matched Build 28. The origins
of the earlier VM client and library were not independently verified.
Multi-user tests remain deferred. See the [lab guide](lab/README.md).

## Русский

### Bionic5 · фиксация продуктового кода 21 декабря 2026 года

На этапе B5-05.12 завершили сверку C01–C14 и T01–T24 для проверенного
профиля [Build 51](docs/bionic/PROVENANCE.md) на amd64. Результаты относятся
к RC2. Финальные Debian-пакеты предстоит собрать и проверить отдельно.

- При сборке и в Docker проверили 38 688 вариантов хранения записей,
  совместимость ABI, откат до очистки, активацию DC2 и отказ при повторе SPA.
- В изолированной VM Ubuntu 18.04.6 (ядро 4.15.0-263, systemd 237) сохранились
  обе записи v1. При сроке хранения 241 с первая фоновая очистка через
  301,55 с повысила нижнюю границу меток. Она сохранилась после перезапуска
  демона и холодного старта VM.
- При продлении через 1 200 с оба правила действовали одновременно 600 с.
  При потере кеша демон перестал выдавать доступ и продолжал удалять
  истёкшие правила. Работу восстановили контролируемым перезапуском.
  При аварийном завершении демона правило может остаться до очистки при старте.
- В T13 смоделировали потерю несброшенных записей виртуального диска.
  Демон отклонил оборванную запись. В T22 для обнаружения старого
  корректного снимка понадобилась внешняя контрольная точка. Физический
  накопитель на устойчивость к отключению питания не испытывали.
- На Arch захвачено 9 600 из 9 600 пакетов. В синтетическом тесте p99
  уплотнения составил 13,727 мс при 118 записях и 489,464 мс при 100 000.
  На нагруженном сервере задержки могут отличаться.

Autopkgtest не запускали. Эксплуатационная приёмка ниже относится к Bionic4.

### Архив Bionic4

**[Релиз Bionic4][release] · 19 декабря 2026 года.** Все пять пакетов выпуска
получены из [Build 37][build], коммит [`4c24e32b3a47`][source]. Перед публикацией
их SHA-256 сверили с контрольными суммами из [испытаний в Docker][runtime].
См. [происхождение пакетов](docs/bionic/PROVENANCE.md#bionic4).

### Build 37 в Docker

- Пакеты `fwknop-server` и `libfko3` вместе обновили с `2.6.9-2` и вместе
  вернули к исходной версии. Клиент запускали из распакованного пакета.
  Проверили содержимое юнита и удаление двух неизменённых файлов SysV.
- В сохранённую тестовую конфигурацию сценарий добавил `MAX_FW_TIMEOUT 1800`.
  При откате он восстановил файлы SysV с помощью `--force-confmiss`,
  заблокировал запрос на перезапуск через `policy-rc.d` и вернул исходный
  `access.conf`.
- Обе версии отклонили повторно отправленные пакеты, принятые другой версией.
  Новый корректный запрос открыл TCP/443 на loopback. Сценарий проверил расчёт
  срока действия в 1800 секунд. Фактического истечения срока не дожидались.

В Docker демон запускали напрямую. Финального прогона Build 37 в VM
перед выпуском не было.

### Эксплуатационная приёмка

19 декабря 2026 года на одном сервере Ubuntu 18.04.6 LTS amd64 успешно
обновили `fwknop-server` и `libfko3` с Bionic3 до Bionic4 Build 37.
Установленные бинарные файлы совпали с файлами из релизных пакетов.
Контрольные суммы конфигурации, ключей и локального юнита сохранились.
Пакет удалил устаревшие файлы SysV. Администратор перезапустил службы
под управлением systemd 237. На сервере использовался iptables 1.6.1.

Клиент Arch Linux, собранный из того же коммита, отправил по UDP два
SPA-запроса на доступ по TCP. Каждый запрос дал доступ на 1800 секунд.

| Проверка | Результат |
|---|---|
| Автоматическое продление | Через 1205 секунд после первого запроса, за 595 секунд до истечения доступа |
| Файловый кэш дайджестов | Число уникальных записей выросло со 113 до 114. Оба дайджеста сохранились. Права `0600`. |
| Истечение срока | Демон зарегистрировал удаление в назначенную секунду. Следующий опрос подтвердил его через 9 секунд. |
| Сохранение доступа | Второе правило осталось активным и зарегистрировало трафик. |
| Стабильность служб | PID демона и приложения за время наблюдения не изменились. |

После ручной перезагрузки systemd запустил Build 37 с прежним локальным
юнитом. В кэше обнаружили 117 уникальных записей. По меткам времени
116 из них появились до загрузки системы и одна после неё. Ошибок
формата не обнаружили. По новому SPA-запросу демон открыл доступ
на 1800 секунд. К моменту проверки новое правило TCP учло 19 пакетов.

На сервере использовали локальный юнит. Запуск с пакетным юнитом, откат
на Bionic3 и отклонение повторно отправленного SPA на этом сервере
не проверяли. Описанную выше проверку повторной отправки провели в Docker.

### Предыдущие испытания в VM

**6E.15D · 13 декабря 2026 года.** Сервер Build 24 и установленный клиент
(Build 21 по данным сопровождающего) успешно работали вместе в VM
с Ubuntu 18.04.6 LTS amd64 под QEMU/KVM. Восемь критериев подтверждены,
три приняты с ограничениями, один подтверждён частично. Разбор проведённых
испытаний завершён. На тот момент в ветке ещё стояла пометка Release Candidate.

[Критерии](#requirements) · [Сборки и измерения](#evidence) · [Архивы](#archives)

### Что подтвердили

- **Клиент.** При запуске от обычного пользователя клиент сообщил версию
  fwknop 2.6.11 и протокол FKO 3.0.0. В первом успешном опыте (6E.7D.3)
  клиент завершился с кодом 0 после одного запуска без автоматических
  повторов. Сервер продолжил работу. В IPv4 появилось ровно одно правило,
  соответствующее запросу. Порядок прежних правил сохранился. Вывод основан
  на сравнении снимков firewall и результате клиента.
- **Сервер.** Build 24 вошёл в основной цикл, обработал SIGTERM и завершился
  с кодом 0. По достижении 30-минутного лимита systemd зарегистрировал для
  службы `Result=timeout`. В отдельном прогоне явная остановка прошла штатно.
  При повторном запуске демон обновил сохранённый PID-файл и удерживал
  блокировку записи. После остановки проверка не обнаружила блокировок
  и открытых дескрипторов файла.
- **Время жизни правила.** Во всех трёх прогонах временное правило исчезло
  при работающем демоне. В следующие три секунды состояние оставалось
  стабильным. [Таблица измерений](#evidence) показывает границы времени удаления.
- **Digest-кэш.** В 6E.8 и 6E.9 размер файла вырос с 66 до 156 байт.
  В 6E.9 исходные байты сохранились в начале файла. Во всех пяти последующих
  точках содержимое побайтово совпало со снимком после запроса, в том числе
  после истечения правила, остановки, перезапуска и окончательного завершения.
  Inode и права `0600` сохранились. Отклонение повторных пакетов не проверяли.
- **Диагностика.** В журнале R2 было 13 записей, включая два ожидаемых
  предупреждения systemd о тайм-ауте. В отдельном прогоне 6E.10 демон вывел
  12 строк. Проверки не выявили дубликатов, маркеров предупреждений, точных
  совпадений с тестовыми ключами или признаков усечения. В отчёте сохранены
  категории и размеры сообщений. Исходный текст вывода удалён.

### Как читать результаты

Первый успешный запрос обработал временный демон R3 в отдельном сетевом
пространстве имён с единственным интерфейсом loopback. Журнал R2 описывает
работу другого экземпляра в родительском пространстве. Начальный снимок
IPv4 у R3 был пустым. После завершения R3 осталась таблица filter с тремя
встроенными цепочками без правил. Итог совпал с эталоном после инициализации
и отличался от пустого начального снимка. В родительском пространстве снимки
IPv4 и IPv6 совпали с эталонами в контрольных точках.

Для измерений использовали новые лабораторные ключи, loopback, UDP-порт
62201, запрос для TCP-порта 443 и серверный тайм-аут 30 секунд. Измеряли
изменения правил. Установление TCP-соединения, доступность извне, сквозную
задержку и количество сетевых пакетов не проверяли. Всего сделали 382 замера
в трёх прогонах с разными задачами. На этапе 6E.11 повторно обработали эти данные.

**B4-OBS-EXP-01 · Закрыто с указанием ограничений 13 декабря 2026 года
(6E.14B).** Для bionic4 принят номинальный тайм-аут в целых секундах.
До установки правила сервер считывает время в целых секундах и прибавляет
действующий тайм-аут. По достижении этой метки правило подлежит удалению.
Фактический момент удаления зависит также от того, когда демон проверит
правило и завершит операцию.

В двух из трёх опытов верхняя граница времени жизни оказалась меньше
30 секунд. Ни один интервал удаления не лежал целиком до метки. Испытания
не устанавливают минимальную или максимальную длительность с момента
установки правила. В Build 24 и Build 28 логика расчёта и проверки срока
совпадает. Измерения относятся к Build 24. Изменений кода не потребовалось.

### Стабильность и потребление ресурсов

В 6E.12 демон работал час без запросов. К пятой минуте RSS достиг 4 548 КиБ
и оставался на этом уровне во всех последующих пятиминутных отчётах.
В 6E.12B клиент завершил 420 циклов за семь часов. Кэш вырос с 66 до
37 866 байт, по 90 байт за цикл. RSS увеличился с 4 648 КиБ на 15-й минуте
до 4 736 КиБ к завершению. По этому прогону нельзя установить причину
прироста или предсказать потребление памяти при более длительной работе.

**6E.12B · REVIEW → PASS AFTER REVIEW.** На отметке 6 400 секунд в замере
с индексом 640 обнаружен один дочерний процесс в состоянии zombie.
Из-за этого проверяющий процесс завершился с кодом 1. Сам демон штатно
завершился с кодом 0. В двух соседних и последних 30 замерах zombie
отсутствовали. Накопления не наблюдали. При опросе каждые десять секунд
PID отдельных дочерних процессов не отслеживали, точная длительность
состояния неизвестна. В 6E.12C–D сохранили исходный результат и решение
по итогам разбора.

### Границы решения

[Матрица](#requirements) основана на критериях, восстановленных в 6E.15A.
В 6E.15C.3 проверили сохранность трёх контрольных цепочек и восьми правил
при запуске, в течение десяти секунд работы и при остановке. Клиент не
запускали. Для оценки использовали отчёт консоли VM и зафиксированный хеш
манифеста. Файлы этого прогона на Arch повторно не проверяли.

По GAP-01 в историческом прогоне M06 R3 совпали 200 пар начальных и
конечных снимков таблиц. Из 92 доступных промежуточных снимков 38 отличались
от начального состояния. Ещё 108 снимков отсутствовали. По конечному
совпадению нельзя установить, какую часть очистки демон выполнил
самостоятельно. Последующие изменения исходников также ограничивают
применимость этих результатов к Build 24.

Наблюдения по PID-файлу и digest-кэшу (`B4-OBS-PID-01` и
`B4-OBS-DIGEST-01`) закрыты. При проверке версии клиент создал начальные
файлы. Наблюдение `OBS-6E-02` закрыли после исправления ошибочного ожидания
в тесте. В протоколе сохранили исходный код завершения теста 1.

### Предыдущие сборки CI

[Build 32](https://github.com/ironmist45/fwknop/actions/runs/49135203711)
прошёл CI со сборочным скриптом 1.2.1 и тремя документированными исключениями
Lintian. Содержимое каталогов server, client, common и lib совпало с Build 28.
Происхождение клиента и библиотеки в той VM независимо не подтверждено.
Многопользовательские испытания отложены. См. [руководство лаборатории](lab/README.md).

[release]: https://github.com/ironmist45/fwknop/releases/tag/2.6.11-0%2Blocal.bionic4
[sums]: https://github.com/ironmist45/fwknop/releases/download/2.6.11-0%2Blocal.bionic4/SHA256SUMS
[build]: https://github.com/ironmist45/fwknop/actions/runs/49393009068
[runtime]: https://github.com/ironmist45/fwknop/actions/runs/50205543050
[source]: https://github.com/ironmist45/fwknop/commit/4c24e32b3a470e8cf25713fa4232ccd9609c16f5

## Requirements

**6E.15D · Final decisions / Итоговые решения**

| ID | Result / Решение | Evidence / Основание | Scope / Объём проверки |
|---|---|---|---|
| FUNC-01 | PASS | 6E.5F.3C, 6E.7D.1–2 | Server identity, PID lock and event loop / Идентичность сервера, блокировка PID и основной цикл |
| FUNC-02 | PASS | 6E.7D.3–5, 6E.12B | Successful client request and 420 cycles / Успешный запрос клиента и 420 циклов |
| FUNC-03 | PASS | 6E.7D.3–5, 6E.10 | Server events and rule changes / События сервера и изменения правил |
| FUNC-04 | PASS WITH LIMITATIONS | 6E.15C.4 | Selected fields matched the lab template. No independent policy approval. / Выбранные поля совпали с шаблоном стенда. Независимой приёмки политики не было. |
| FUNC-05 | PASS | 6E.7D.4–5 | One addition, no deletions in the single-request trial / В одиночном опыте одна запись добавлена, ни одна не удалена при запросе |
| FUNC-06 | PASS | 6E.8–11, 6E.14B | Whole-second expiry marker / Метка истечения с точностью до целой секунды |
| FUNC-07 | PASS WITH LIMITATIONS | 6E.15C.4 | Order and restoration on a minimal baseline. No request with foreign rules. / Порядок и восстановление в минимальной конфигурации. Запрос со сторонними правилами не проверяли. |
| FUNC-08 | PASS | 6E.9, 6E.12B | Cache growth and persistence / Прирост и сохранность кэша |
| FUNC-09 | PASS | 6E.12, 6E.12B–D | Process continuity after review / Непрерывность работы подтверждена после разбора |
| FUNC-10 | PASS | 6E.7E, 6E.10, 6E.12B | No unexpected markers in reviewed logs / Неожиданных признаков ошибок в проверенных журналах не выявлено |
| GAP-01 | PARTIAL | 6E.15C.5 | INIT-03 · Historical backend checks only / Только исторические проверки возможностей backend |
| GAP-02 | PASS WITH LIMITATIONS | 6E.15C.3 | INIT-08 · Control rules preserved without a client / Контрольные правила сохранены в опыте без клиента |

## Evidence

### Build identity / Идентификация сборок

| Release / Релиз | Evidence / Основание |
|---|---|
| [Build 37][build] | [`4c24e32b3a47`][source] · [SHA256SUMS][sums] |
| [Docker][runtime] | [`d905c1b0713e`](https://github.com/ironmist45/fwknop/commit/d905c1b0713ed8452637381c481a38ef7fd341ec) |

**Earlier builds / Предыдущие сборки**

| Component / Компонент | Evidence / Основание |
|---|---|
| Debian packages / Пакеты | `2.6.11-0+local.bionic4` · amd64 · `fwknop-client`, `fwknop-server`, `libfko3` |
| Server / Сервер | Build 24 · runtime banner / журнал запуска · `93c7861a27ba` |
| Source / Исходники | [`93c7861a27baa9127313f420e5219600d578339c`](https://github.com/ironmist45/fwknop/commit/93c7861a27baa9127313f420e5219600d578339c) |
| Client / Клиент | Build 21 · maintainer report / данные сопровождающего · expected commit / ожидаемый коммит `7c82f1c33969eb3a26e7e6146662a32b54417b14` |
| Expiry calculation / Расчёт метки | [Server clock / Часы сервера](https://github.com/ironmist45/fwknop/blob/93c7861a27baa9127313f420e5219600d578339c/server/fw_util_iptables.c#L1773-L1781) · [Addition / Сложение](https://github.com/ironmist45/fwknop/blob/93c7861a27baa9127313f420e5219600d578339c/server/fwk_budget.c#L29-L39) |
| Build 32 · CI | [`d751ac7ea748afceb534b3c9fbe2caeeaffeee3a`](https://github.com/ironmist45/fwknop/commit/d751ac7ea748afceb534b3c9fbe2caeeaffeee3a) · [Run 49135203711](https://github.com/ironmist45/fwknop/actions/runs/49135203711) |

### Resource samples / Замеры ресурсов

| Run / Прогон | Duration / Время | Samples / Замеры | FD range / Дескрипторы | Samples with zombies / Замеры с zombie | Mean daemon CPU / Средняя загрузка CPU демоном |
|---|---|---:|---|---:|---:|
| 6E.12 · Idle / Простой | 1 h / 1 ч | 361 | 5–6 | 0 | 0.1153% |
| 6E.12B · 420/420 cycles / циклов | 7 h / 7 ч | 2521 | 5–6 | 1 | 0.1205% |

### Timing / Время жизни

| Run / Прогон | Samples / Замеры | Lifetime bounds, s / Границы, с¹ | Removal relative to marker, ms / Удаление относительно метки, мс |
|---|---:|---:|---:|
| 6E.8 | 129 | 29.630781 … 30.172753 | +13.397 … +286.261 |
| 6E.9 | 127 | 29.247179 … 29.768563 | −170.691 … +88.964 |
| 6E.10 | 126 | 28.939757 … 29.474714 | −113.385 … +152.915 |

¹ The refined upper bounds use the last sample before first detection when
available. A range spanning zero leaves the order of removal and marker uncertain.

¹ Для уточнения верхней границы использован последний замер перед первым
обнаружением правила, если он был. Когда интервал включает ноль, порядок
удаления и наступления метки определить нельзя.

## Archives

The maintainer verified five input archives on Arch Linux. Their 854 records
include repeated references. The separate 6E.15D checkpoint contains these
archives and the review files. Its 32 records are counted at the outer level.
Archives are stored outside the repository.

На Arch Linux проверены пять входных архивов. В 854 записях встречаются
повторные ссылки. Сводный архив 6E.15D включает эти архивы и материалы
разбора. Его 32 записи подсчитаны на внешнем уровне. Архивы хранятся
отдельно от репозитория.

| Stage / Этап | Bytes / Байт | Records / Записи | SHA-256 (.tar.gz) |
|---|---:|---:|---|
| 6E.5F | 30393 | 287 | `82344e01d4486c4472af94e99ecf8226e355feabed87424f1e5d696e4d96bef3` |
| 6E.7 | 54855 | 415 | `91010c83c6c35d92bbb606fddb573527ee33bde785623cc38b86a2aa0a52c458` |
| 6E.8–11 | 27340 | 102 | `7fafd31fbc0b0c5cc31cffc61f5613f94ccfb4c5fb15e3ca53d3bdb60d011b32` |
| 6E.12 | 119457 | 44 | `29867d38e90fe97354dfa3a449bab1c580812118c443b105155359fe24b27edb` |
| 6E.14B | 10339 | 6 | `e501ce79bfdbdee5e5283b5169fc55e630967f03abffc916853516e9bad48db9` |
| **6E.15D** | **286252** | **32** | `e8e8b069be02216ed084e290cd0d7dddcc026f00bcbdcdadf2fd833105a87e93` |

- Checkpoint / Сводный архив — `fwknop-B4-06.8D.6E.15D.tar.gz`
- 6E.15D · SHA-256 · `SHA256SUMS` — `1e60c422234e9dfded58409d6cdf52eaf4ca22ab6bfb4730897d213288151b6e`
- 6E.15C.3 · VM manifest, console only / манифест VM по данным консоли — `e4ea283846e3e573ab6e594e8e1e8cf4bf0184944de4c10a9f1e337169112219`
