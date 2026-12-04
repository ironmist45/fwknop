# Rollback policy

## Status

Rollback testing is pending.

This document defines the required rollback strategy.
No downgrade procedure has been approved for production.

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

The final executable rollback runbook requires successful
completion of these tests.
