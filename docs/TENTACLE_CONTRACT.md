# Tentacle evidence-confidence contract

A collector may declare a reviewed `evidence_class` only when its evidence provenance is genuinely independent from other declared classes.

- `evidence_confidence` contributes to the asset existence index.
- `attribution_confidence` is a separate index and defaults to zero.
- Repeated observations within one class contribute only the strongest current score.
- Distinct reviewed classes combine deterministically; TTL-expired evidence is ignored.
- Unclassified sources do not increase either index.
- These are operational confidence indices, not calibrated probabilities.

DNS resolution, CT issuance, ASN ownership, shared-hosting relationships, reachability, and the VERIFIED operator scope state do not by themselves prove that an asset is owned by the organisation. Current built-in Runner classifications therefore contribute zero to attribution. A non-zero attribution contribution requires direct, separately reviewed ownership evidence and must not be inferred from technical existence.

## Reviewed built-in Runner classes

| Evidence class | Sources | Existence index | Attribution index |
|---|---|---:|---:|
| dns_resolver_observation | DNS A/AAAA, DNS history | 0.80 | 0 |
| certificate_transparency | CT names/certificate inventory | 0.85 | 0 |
| active_network_probe | verified TCP reachability/network scan | 0.95 | 0 |
| http_head_metadata | verified HTTP HEAD metadata/crawler | 0.75 | 0 |

These fixed scores are conservative operational weights for the initial evidence model, not empirical probabilities. They require future calibration. Other sources remain unclassified until their provenance and independence are reviewed.


## Direct DNS control evidence

An operator may explicitly request a short-lived nonce challenge for a VERIFIED, non-excluded domain asset. The nonce is published as a TXT value at the exact _aegis-verification.<domain> name. AEGIS stores only the token hash and returns the raw token once. Verification requires matching exact TXT evidence from at least two configured resolvers with no resolver errors or disagreement. The asset is rechecked for VERIFIED scope and exclusions immediately before lookup.

A successful challenge is recorded as evidence class `dns_control_challenge`, distinct from DNS A/AAAA, CT, ASN or reachability. Its attribution contribution is time-bounded by DNS TXT TTL (capped at one hour). It proves technical control of that DNS name at verification time, not legal ownership, corporate identity or control over all subdomains, IPs or hosting accounts. Failure, resolver disagreement, partial answers, one resolver or expiry never raises attribution confidence.
