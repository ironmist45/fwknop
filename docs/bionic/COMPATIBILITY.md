# Bionic compatibility

## Scope

This backport targets the existing Ubuntu 18.04 amd64 package
installation model, not current Debian NFQ-based installations.

| Component | Target | Verification |
|---|---|---|
| Ubuntu | 18.04.6 LTS | Target runtime verified |
| Linux kernel | 4.15 series | Target 4.15.0-263-generic verified |
| glibc | 2.27 | ELF audit passed; maximum GLIBC requirement 2.15 |
| GCC | 7 | Bionic build passed |
| Autoconf | 2.69 | Compatibility patch and build verified |
| systemd | 237 | Target cold boot verified |
| iptables | 1.6.1 | Isolated and target runtime verified |
| GPGME | Bionic package | Current ESM library mapping verified on target |
| libpcap | Bionic package | PCAP startup and SPA verified on target |
| libfko SONAME | libfko.so.3 | ELF and exported-symbol checks passed |

## Package compatibility

The library package retains the name libfko3.

The modern Debian libfko3t64 package name is deliberately
not adopted.

The original Bionic symbols file is retained as the ABI reference.
The binary audit found 69 exported symbols unchanged relative to bionic1.

## Capture backend

Modern Debian packaging enables NFQ instead of PCAP.

This backport deliberately retains PCAP compatibility.
NFQ-specific Debian configuration patches are excluded.

Interface loss and recovery must be tested separately.

## Configuration compatibility

The following administrator-managed paths must be preserved:

- /etc/fwknop/access.conf
- /etc/fwknop/fwknopd.conf
- /etc/systemd/system/fwknop-server.service

Bionic4 retires the SysV script and /etc/default/fwknop-server.
Follow the [migration procedure](DEPLOYMENT.md#service-lifecycle) to retain
local options and boot policy. Test clean install, upgrade with edited and
unedited defaults, a local full unit, drop-ins, disabled and enabled units,
abort recovery, removal and purge in the Bionic VM.

Runtime directory and persistent digest cache paths must
remain consistent with the administrator's configuration.

Compile-time defaults must be inspected after building.
Clean-install behavior must be tested independently.

The package must not replace existing local systemd units.

## SPA compatibility

The original Bionic package already patches the SPA protocol
version to 3.0.0.

Upstream 2.6.11 uses the same protocol version.

Functional SPA interoperability passed in the tested isolated and target environments.

MAX_FW_TIMEOUT must be checked against the client's renewal interval.
On the qualified target, the existing 1800-second authorization and
1200-second renewal interval were preserved by explicitly setting
MAX_FW_TIMEOUT to 1800. The target SPA rule lifetime was verified
after cold boot. This is not a universal recommended timeout.

## Replay cache compatibility

The reviewed upstream file-based digest cache formats match
between versions 2.6.9 and 2.6.11.

Cross-version replay rejection and cache compatibility passed in
the isolated upgrade/downgrade scenario. Target cache bytes were
preserved across upgrade and reboot, and new records were appended.
A live replay test on the production target was not performed.

No existing replay digest cache may be discarded automatically.
