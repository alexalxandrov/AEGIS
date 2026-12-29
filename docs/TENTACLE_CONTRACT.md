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

## Evidence confidence metadata

A collector may declare `evidence_class` only when its provenance is a
reviewed evidence-independence group. This is separate from `mode`:
`passive`/`active` describes execution policy, not evidence independence.
Collectors with no reviewed class leave it unset and do not raise asset
confidence.

- `evidence_confidence` (0..1) describes the strength of this observation for
  asset existence. The default is 0.5 and is an operational index, not a
  calibrated probability.
- `attribution_confidence` (0..1) is separate and must remain 0 unless the
  observation directly supports that the asset belongs to the organisation.
- Repeated observations in one evidence class contribute only the strongest
  current value. Distinct declared classes combine with a deterministic
  noisy-OR index; expired evidence (when TTL is present) is ignored.
- Do not declare two collectors independent merely because they have different
  names if they rely on the same upstream dataset or resolver.

Current support does not classify every existing collector. Until adapters are
reviewed and tagged, their observations do not alter the asset confidence
indices. No attribution score is inferred from a domain suffix, DNS resolution,
ASN ownership, CDN relationship, or mere VERIFIED scope.
