# Source provenance

## Bionic5 · Product code freeze · 2026-12-21

| RC2 reference / Эталон RC2 | Value / Значение |
|---|---|
| Debian | `2.6.11-0+local.bionic5~rc2` |
| [Build 51](https://github.com/ironmist45/fwknop/actions/runs/50740081366) | Run 50740081366 · attempt 1 · artifact 17412416917 |
| Commit | `0540b88f3b467eae762324be40ce2fc3763ed13c` |
| Git tree | `9d794f30df87ae4a4c11ff6e4e785a9e7799208f` |
| source.tar SHA-256 | `9b18e9aba0beda3f8bf57d1725832356a191b99222865269f27b83d660039e67` |
| ZIP SHA-256 | `59309508fd8e57946cb68ab6c4a280f3cfaa17fe6e5562af0d839f453ec13aa6` |

**English.** These identifiers cover RC2 only. For Bionic5 record the
`backport/bionic` commit, run and attempt, archive digest, source hash
and all five package hashes separately. Verify the package manifests,
.changes and .buildinfo before publication. Build identifiers change.

**Русский.** Таблица относится только к RC2. Для Bionic5 отдельно зафиксируйте
коммит `backport/bionic`, запуск и попытку CI, хеши архива, исходников и пяти
пакетов. До публикации сверьте манифесты, .changes и .buildinfo. Номер
сборки и идентификатор коммита в бинарных файлах изменятся.

## Bionic4

[Published on 19 December 2026](https://github.com/ironmist45/fwknop/releases/tag/2.6.11-0%2Blocal.bionic4) · [SHA256SUMS](https://github.com/ironmist45/fwknop/releases/download/2.6.11-0%2Blocal.bionic4/SHA256SUMS)

The fork published five packages from Build 37. The release script matched each
package against the build and runtime manifests and compared all six uploaded
files byte for byte before and after publication. The release tag stays on the
build commit. Later documentation edits do not change the published packages.

В релиз вошли пять пакетов Build 37. Сценарий сверил каждый пакет с контрольными
суммами сборки и испытаний, затем побайтово проверил все шесть файлов до и после
публикации. Тег указывает на коммит сборки. В исходниках по тегу сохранилась
пометка Release Candidate. Последующие правки документации не меняют пакеты.

| Record / Данные | Reference / Идентификатор |
|---|---|
| Tag / Тег | `2.6.11-0+local.bionic4` |
| Build 37 · [49393009068](https://github.com/ironmist45/fwknop/actions/runs/49393009068) | `4c24e32b3a470e8cf25713fa4232ccd9609c16f5` |
| Docker · [50205543050](https://github.com/ironmist45/fwknop/actions/runs/50205543050) | `d905c1b0713ed8452637381c481a38ef7fd341ec` |
| Build ZIP · SHA-256 | `6d9df3d96ca078141ed91c8eda12ba8c19f6a8e76a4726892665d5fa6968866f` |
| Docker ZIP · SHA-256 | `f2146feee4873596ee81658a829035cab5c32e79fb3380162b26f2d5becdb89d` |
| SHA256SUMS · SHA-256 | `b5f5488f8fef22f4502371fe37911abaa766614fc7ca1351c67555d0ff7ab054` |

[Scope of testing](../../TESTING.md#english) · [Границы испытаний](../../TESTING.md#русский)

## Upstream repository

https://github.com/mrash/fwknop

Release: 2.6.11

Tag object:

    5a92b5510ddb30ae1a954fe69b59df3e07c6a40e

Release commit:

    d62c26cf2329dd337ec31e86ee3f0294432e3f3a

No OpenPGP signature marker was found in the Git tag.

## Reviewed post-release snapshot

    0edd33841771a73ff178b334c48e1f4389d656ac

Nine post-release commits were reviewed.

The only selected post-release source patch is:

    7605573040604cf899fee4fff21fa0c6e6bc5c37

## Original release archive

Filename:

    fwknop_2.6.11.orig.tar.gz

SHA-256:

    bcb4e0e2eb5fcece5083d506da8471f68e33fb6b17d9379c71427a95f9ca1ec8

Detached signature SHA-256:

    930a0a7cb2c68d456a1d66e02de86249b08f6f30d64460a5211f1afc1f653cda

## Signing key

Primary fingerprint:

    4D6644A9DA036904BDA2CB90E6C9E3350D3E7410

The release archive signature was successfully verified
using the key distributed in Debian packaging.

The signature uses legacy DSA-1024 and SHA-1.

GnuPG reported GOODSIG and VALIDSIG, but TRUST_UNDEFINED.

Independent authentication of the key owner remains pending.
Cryptographic policy must not be weakened to accept signatures.

## Release archive comparison

| Result | Files |
|---|---:|
| Identical common regular files | 622 |
| Different common regular files | 0 |
| Git-only regular files | 579 |
| Archive-only regular files | 29 |

This comparison does not establish full tree identity.
Symlinks and file modes were outside its scope.

## Packaging references

- Ubuntu Bionic: 2.6.9-2.
- Debian Trixie: 2.6.11-2.
- Debian Sid: 2.6.11-4.

Ubuntu archive:

https://archive.ubuntu.com/ubuntu/pool/universe/f/fwknop/

Debian archive:

https://deb.debian.org/debian/pool/main/f/fwknop/

Downloaded source components were checked against their
respective DSC SHA-256 manifests.

Independent authentication through signed archive metadata
or trusted source package signatures remains mandatory.

## Accepted bionic3 artifact provenance

See [ACCEPTANCE.md](ACCEPTANCE.md) for the exact source commit,
CI run identifiers and SHA-256 identities of the production
package pair. The release tag must identify that source commit,
not the subsequent documentation commit.

The original Bionic rollback package bytes were matched against
the reviewed package set. The stock source descriptor signature
was not independently verified. Hash matching is not equivalent
to independent source authentication; the original key trust
limitation documented above also remains.

## Provenance policy

Local evidence checkpoints must remain immutable.

Artifact checksums establish integrity relative to a manifest.
They do not independently establish publisher authenticity.

Production secrets and operational logs must not be committed.
