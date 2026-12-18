# Bionic package policy reference

The reference describes the five installable packages from the accepted
`2.6.11-0+local.bionic3` build. The audit compares archive member types,
permissions, numeric ownership, paths and link targets. It records conffiles,
maintainer script and trigger hashes, and direct ELF dependencies. File sizes,
timestamps and executable contents may change between builds.

* Source commit: `947bc32b97d2c787f4a41fcecf90b2f74943550c`
* GitHub Actions run: `47432281735`, attempt `1`
* Archive: `fwknop-bionic-amd64-47432281735-1.zip`
* Archive SHA-256: `55a2b320c3b8314cd8ae6433fb447ea6d87b7fd7954aa17ee5970fe0f1700b47`

To verify the reference, check the archive digest, extract its five
`packages/*.deb` files, then run from the source root:

```sh
bash ci/check-bionic-packages.sh packages 2.6.11-0+local.bionic3 evidence
```

Review intended package layout or dependency changes against
`evidence/package-policy.diff` before updating the tracked reference.
The three readelf reports contain the hardening results for the installed
client, daemon and shared library. Debug packages and runtime behavior are
outside the scope of this check.
