# AEGIS Tentacle contract

The supported contract is aegis.tentacles.base.BaseTentacle. The old
aegis.tentacle.Tentacle import is retained as an alias to that same class,
but the old run(conn, asset) -> list signature is no longer supported.

## Required interface

- Subclass BaseTentacle.
- Set a unique name.
- Implement run(self, target).
- Return a mapping of observation field names to values. The Engine persists
  that mapping against the target asset and records the tentacle name as source.
- Keep run focused on collection. Do not write the same observations to the
  database directly and then return them, or they may be recorded twice.

## Scope declaration

Passive collectors use the default mode = "passive". Active collectors must
declare mode = "active", requires_scope = True, or the legacy active = True flag.
The Engine gates active work through VERIFIED-scope and exclusion checks
immediately before execution. Do not mark a collector active merely to change
its display category; these flags have authorization semantics.

## Discovery and registration

Modules placed under aegis/tentacles are imported by the Engine automatic
registry. Keep examples outside that package so a demonstration collector is
not silently registered as a production source. For an isolated local test,
import the example and call engine.register_tentacle(name, Class).

## No-op example

See examples/tentacle_example.py. It subclasses the canonical base class,
returns an empty mapping, and performs no network or database I/O. Its behavior
is exercised by tests/test_tentacle_contract.py.
