# Rollback policy

## Status

The isolated Bionic two-package upgrade and downgrade passed
(runtime CI run 47454414031). A production downgrade was not
required or executed. This document states the rollback policy,
not an unconditional approval for any target.

## Original package versions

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

The isolated evidence establishes the original -> backport ->
original sequence, including conffile restoration and cross-version
replay checks. A full additional re-upgrade in that same rollback
scenario is not established by this evidence; the target upgrade
was separately successful. Retain the original package pair and
protected configuration backups. Do not automatically restore an
old cache or an entire saved firewall ruleset.
