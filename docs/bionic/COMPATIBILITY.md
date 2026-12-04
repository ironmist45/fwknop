# Bionic compatibility

## Scope

This backport targets the existing Ubuntu 18.04 amd64 package
installation model, not current Debian NFQ-based installations.

| Component | Target | Verification |
|---|---|---|
| Ubuntu | 18.04.6 LTS | Baseline identified |
| Linux kernel | 4.15 series | Runtime pending |
| glibc | 2.27 | ELF audit pending |
| GCC | 7 | Build pending |
| Autoconf | 2.69 | Patch applicability verified |
| systemd | 237 | Runtime pending |
| iptables | 1.6.1 | Runtime pending |
| GPGME | Bionic package | Build pending |
| libpcap | Bionic package | Build pending |
| libfko SONAME | libfko.so.3 | ELF audit pending |

## Package compatibility

The library package retains the name libfko3.

The modern Debian libfko3t64 package name is deliberately
not adopted.

The original Bionic symbols file is retained as the ABI reference.
The actual exported symbols must be verified after compilation.

## Capture backend

Modern Debian packaging enables NFQ instead of PCAP.

This backport deliberately retains PCAP compatibility.
NFQ-specific Debian configuration patches are excluded.

Interface loss and recovery must be tested separately.

## Configuration compatibility

The following administrator-managed paths must be preserved:

- /etc/fwknop/access.conf
- /etc/fwknop/fwknopd.conf
- /etc/default/fwknop-server
- /etc/systemd/system/fwknop-server.service

Runtime directory and persistent digest cache paths must
remain consistent with the administrator's configuration.

Compile-time defaults must be inspected after building.
Clean-install behavior must be tested independently.

The package must not replace existing local systemd units.

## SPA compatibility

The original Bionic package already patches the SPA protocol
version to 3.0.0.

Upstream 2.6.11 uses the same protocol version.

Functional interoperability must still be tested.

The MAX_FW_TIMEOUT behavior requires explicit verification
against existing client authorization renewal intervals.

## Replay cache compatibility

The reviewed upstream file-based digest cache formats match
between versions 2.6.9 and 2.6.11.

Upgrade and downgrade compatibility remain runtime test
requirements.

No existing replay digest cache may be discarded automatically.
