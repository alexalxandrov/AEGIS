"""Canonical rule catalogue and conservative finding classification metadata."""
from __future__ import annotations

from dataclasses import dataclass

from .finding_identity import DEFAULT_RULE_VERSION
CLASSIFICATIONS = frozenset({"fact", "warning", "hypothesis", "unclassified"})
SOURCE_DIAGNOSTIC = "source_diagnostic"


def is_source_diagnostic(event: dict) -> bool:
    """Source failures are scan diagnostics, never target-state findings."""
    return (
        str(event.get("classification") or "").strip().lower() == SOURCE_DIAGNOSTIC
        or str(event.get("event_type") or "").strip().lower() == SOURCE_DIAGNOSTIC
        or str(event.get("kind") or "").strip().lower() == SOURCE_DIAGNOSTIC
    )


@dataclass(frozen=True)
class FindingRule:
    kind: str
    classification: str
    proof_class: str
    version: str = DEFAULT_RULE_VERSION


def _rules(classification: str, proof_class: str, kinds: tuple[str, ...]):
    return {
        kind: FindingRule(kind, classification, proof_class)
        for kind in kinds
    }


RULES: dict[str, FindingRule] = {}
RULES.update(_rules(
    "fact", "source_observation",
    (
        "DNS_NEW", "DNS_CHANGE", "DNS_A_PRESENT", "DNS_AAAA_PRESENT", "NS_CHANGE", "MX_CHANGE", "TXT_CHANGE",
        "CNAME_CHANGE", "PORTS_SEEN", "PORT_CLOSED", "ASN_CHANGE", "NEW_ASSET",
        "RDAP_NS_CHANGE", "RDAP_STATUS", "CERT_ISSUER_CHANGE",
        "CERT_CHANGE", "HTTP_STATUS_CHANGE", "SERVER_CHANGE", "NEW_CERTS",
    ),
))
RULES.update(_rules(
    "warning", "rule_derived_from_observation",
    (
        "NEW_PORT", "NEW_VULN", "HEADER_REMOVED", "NO_SPF", "NO_DMARC",
        "DOMAIN_EXPIRING", "TLS_INVALID", "CERT_EXPIRING", "NO_HSTS",
        "NO_HTTPS_REDIRECT",
    ),
))


def get_rule(kind: str) -> FindingRule | None:
    """Return a registered rule; unknown/legacy kinds remain unclassified."""
    return RULES.get(str(kind or "").strip().upper())


def registered_rule_kinds() -> tuple[str, ...]:
    """Return a stable, sorted view for docs/tests and UI rule inventories."""
    return tuple(sorted(RULES))


def resolve_classification(
    kind: str,
    *,
    classification: str | None = None,
    proof_class: str | None = None,
    rule_version: str | None = None,
    is_hypothesis: bool = False,
) -> dict[str, str | bool]:
    """Resolve metadata conservatively; callers cannot self-promote unknown rules.

    A registered rule owns its default classification and proof class. Callers
    may downgrade it to hypothesis/unclassified, but cannot relabel it as a
    different positive class or supply stronger/foreign proof metadata.
    Unknown rule kinds remain unclassified unless explicitly marked as a
    hypothesis; an event payload cannot turn an unregistered kind into a fact
    or warning.
    """
    if not isinstance(is_hypothesis, bool) and is_hypothesis not in (0, 1):
        raise ValueError("is_hypothesis must be a boolean")

    rule = get_rule(kind)
    requested_class = (
        str(classification).strip().lower()
        if classification is not None else None
    )
    requested_proof = (
        str(proof_class).strip().lower()
        if proof_class is not None else None
    )

    if requested_class is not None and requested_class not in CLASSIFICATIONS:
        raise ValueError(f"Unsupported finding classification: {requested_class}")

    hypothesis = bool(is_hypothesis) or requested_class == "hypothesis"
    if rule is None:
        if requested_class not in (None, "unclassified", "hypothesis"):
            raise ValueError(
                f"Unregistered finding rule {kind!r} cannot be classified as "
                f"{requested_class!r}"
            )
        if requested_proof not in (None, "unclassified", "inferred"):
            raise ValueError(
                f"Unregistered finding rule {kind!r} cannot claim proof "
                f"{requested_proof!r}"
            )
        resolved_class = "hypothesis" if hypothesis else "unclassified"
        resolved_proof = "inferred" if hypothesis else "unclassified"
    else:
        allowed_classes = {rule.classification, "unclassified", "hypothesis"}
        if requested_class is not None and requested_class not in allowed_classes:
            raise ValueError(
                f"Rule {rule.kind!r} is registered as {rule.classification!r}; "
                f"cannot relabel it as {requested_class!r}"
            )
        if hypothesis:
            resolved_class = "hypothesis"
            resolved_proof = "inferred"
        elif requested_class == "unclassified":
            resolved_class = "unclassified"
            resolved_proof = "unclassified"
        else:
            resolved_class = rule.classification
            resolved_proof = rule.proof_class

        if requested_proof is not None and requested_proof != resolved_proof:
            raise ValueError(
                f"Rule {rule.kind!r} requires proof class {resolved_proof!r}, "
                f"not {requested_proof!r}"
            )

    version = str(
        rule_version
        or (rule.version if rule is not None else DEFAULT_RULE_VERSION)
    ).strip()[:80] or DEFAULT_RULE_VERSION
    return {
        "classification": resolved_class,
        "proof_class": resolved_proof,
        "rule_version": version,
        "is_hypothesis": resolved_class == "hypothesis",
    }
