"""Offline release checks for structured, operator-authorized snapshots.

Hashes and authorities are declared values, not independently verified evidence.
This module does not read artifacts, contact a network, sign, or deploy.
"""

import re


_SNAPSHOT_FIELDS = {"program_id", "artifact_sha256", "upgrade_authority", "signals"}
_POLICY_FIELDS = {"program_id", "approved_candidate_sha256", "expected_upgrade_authority"}
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _authority(value):
    return value is None or _text(value)


def _digest(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _signals(value):
    return type(value) is list and all(_text(item) for item in value) and len(set(value)) == len(value)


def _block(blockers, code, detail):
    blockers.append({"code": code, "detail": detail})


def _check_input(value, label, required, validators, blockers, optional=frozenset()):
    code = "invalid_" + label
    if type(value) is not dict:
        _block(blockers, code, label + " must be an object.")
        return False

    count_before = len(blockers)
    for field in sorted(required - value.keys()):
        _block(blockers, code, "Missing " + label + "." + field + ".")
    if value.keys() - required - optional:
        _block(blockers, code, label + " contains unknown fields.")
    for field, validator in validators.items():
        if field in value and not validator(value[field]):
            _block(blockers, code, "Malformed " + label + "." + field + ".")
    return len(blockers) == count_before


def _snapshot_valid(value, label, blockers):
    return _check_input(
        value, label, _SNAPSHOT_FIELDS,
        {"program_id": _text, "artifact_sha256": _digest,
         "upgrade_authority": _authority, "signals": _signals}, blockers,
    )


def evaluate_release(
    baseline: dict, candidate: dict, policy: dict, observed: dict | None = None,
) -> dict:
    """Compare local snapshot claims with policy; return JSON-serializable decisions.

    Preflight pins both program identities and the candidate hash/authority.
    Novel signals need explicit approval. Removed signals are informational.
    When supplied, the observed snapshot is checked against the policy's program,
    hash, and authority pins. Observed signals are schema-checked, not compared.
    Baseline authority is historical; an intentional change must use the pinned
    candidate authority. Identifiers are case-sensitive opaque strings. Hash
    comparison is case-insensitive. A pass never authenticates the inputs.
    """
    preflight = []
    baseline_valid = _snapshot_valid(baseline, "baseline", preflight)
    candidate_valid = _snapshot_valid(candidate, "candidate", preflight)
    policy_valid = _check_input(
        policy, "policy", _POLICY_FIELDS,
        {"program_id": _text, "approved_candidate_sha256": _digest,
         "expected_upgrade_authority": _authority, "approved_new_signals": _signals},
        preflight, {"approved_new_signals"},
    )

    added = []
    removed = []
    if baseline_valid and candidate_valid:
        baseline_signals = set(baseline["signals"])
        candidate_signals = set(candidate["signals"])
        added = sorted(candidate_signals - baseline_signals)
        removed = sorted(baseline_signals - candidate_signals)

    if policy_valid:
        if baseline_valid and baseline["program_id"] != policy["program_id"]:
            _block(preflight, "baseline_program_id_mismatch", "Baseline program ID does not match policy.")
        if candidate_valid:
            if candidate["program_id"] != policy["program_id"]:
                _block(preflight, "candidate_program_id_mismatch", "Candidate program ID does not match policy.")
            if candidate["artifact_sha256"].lower() != policy["approved_candidate_sha256"].lower():
                _block(preflight, "candidate_hash_mismatch", "Candidate hash does not match the approved hash.")
            if candidate["upgrade_authority"] != policy["expected_upgrade_authority"]:
                _block(preflight, "candidate_authority_mismatch", "Candidate authority does not match policy.")
        if set(added) - set(policy.get("approved_new_signals", [])):
            _block(preflight, "unapproved_new_signals", "Candidate introduces signals not approved by policy.")

    post = []
    if observed is not None:
        observed_valid = _snapshot_valid(observed, "observed", post)
        if not policy_valid:
            _block(post, "invalid_policy", "Observed parity cannot be checked against invalid policy.")
        if observed_valid and policy_valid:
            if observed["program_id"] != policy["program_id"]:
                _block(post, "observed_program_id_mismatch", "Observed program ID does not match policy.")
            if observed["artifact_sha256"].lower() != policy["approved_candidate_sha256"].lower():
                _block(post, "observed_hash_mismatch", "Observed hash does not match the approved hash.")
            if observed["upgrade_authority"] != policy["expected_upgrade_authority"]:
                _block(post, "observed_authority_mismatch", "Observed authority does not match policy.")

    return {
        "ok": not preflight and not post,
        "preflight": {
            "status": "blocked" if preflight else "pass",
            "blockers": preflight,
            "added_signals": added,
            "removed_signals": removed,
        },
        "post_deploy": {
            "status": "not_requested" if observed is None else ("blocked" if post else "pass"),
            "blockers": post,
        },
    }
