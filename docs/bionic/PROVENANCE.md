# Source provenance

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
