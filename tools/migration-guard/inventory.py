"""Offline inventory of previously produced PQscan JSON, not a scanner."""

from copy import deepcopy

_RATINGS = ("none detected", "review", "exposed", "error", "unknown")
_SIGNAL_FIELDS = ("signal", "severity", "label", "detail", "count", "reach", "depth")
_KEY_FIELDS = ("address", "on_curve", "usage", "reach", "resolved")
_REFERENCE_FIELDS = ("program_id", "name")
_CONTROL_FIELDS = (
    "loader", "upgradeable", "upgrade_authority", "authority_kind", "last_deploy_slot",
)


def _records(value, field):
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{field} must be an array of objects")
    return value


def _strings(value, field):
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"{field} must be an array of strings")
    return list(value)


def _fields(record, names):
    return {name: deepcopy(record.get(name)) for name in names}


def _signal(record):
    signal = _fields(record, _SIGNAL_FIELDS)
    review = signal["severity"] != "info" or signal["label"] != "info"
    signal["human_review_required"] = review
    signal["review_instruction"] = (
        "Confirm what the signal protects, whether the relevant path is used, and "
        "whether the reported consequence applies using authorized source or design evidence. "
        "Missing reachability or no path found is not proof of dead code."
        if review else None
    )
    return signal


def _program(record, index):
    field = f"programs[{index}]"
    source_rating = record.get("rating")
    rating = source_rating if source_rating in _RATINGS else "unknown"
    signals = [_signal(s) for s in _records(record.get("findings", []), f"{field}.findings")]
    references = [
        {**_fields(ref, _REFERENCE_FIELDS), "status": "unconfirmed_reference"}
        for ref in _records(record.get("references", []), f"{field}.references")
    ]
    reported_exposed = _strings(
        record.get("depends_on_exposed", []), f"{field}.depends_on_exposed"
    )
    keys = [
        _fields(key, _KEY_FIELDS)
        for key in _records(record.get("embedded_keys", []), f"{field}.embedded_keys")
    ]
    notes = _strings(record.get("notes", []), f"{field}.notes")
    control = _fields(record, _CONTROL_FIELDS)
    flag = control["upgradeable"]
    if flag is not None and not isinstance(flag, bool):
        raise ValueError(f"{field}.upgradeable must be a boolean or null")
    control["status"] = (
        "reported_upgradeable" if flag is True
        else "reported_no_upgrade_key" if flag is False
        else "unknown"
    )
    reasons = []
    if rating == "error" or record.get("error") is not None:
        reasons.append("Resolve the reported scan failure before assessing coverage.")
    if rating == "unknown":
        reasons.append("Confirm the missing or unrecognized scanner rating.")
    findings_known = "findings" in record
    if not findings_known:
        reasons.append("The source did not report findings for this row; verify coverage.")
    if rating in ("review", "exposed") or any(s["human_review_required"] for s in signals):
        reasons.append("Verify what the static signals protect before assigning migration impact.")
    if references or reported_exposed:
        reasons.append("Verify whether the referenced program is actually called or relied on.")
    if keys:
        reasons.append("Verify how embedded addresses are used; presence does not prove authority.")
    return {
        **_fields(record, ("name", "program_id", "error", "elf_size", "graph")),
        "rating": rating,
        "source_rating": deepcopy(source_rating),
        "signals": signals,
        "signals_status": (
            "unavailable" if rating == "error" or record.get("error") is not None
            else "reported" if findings_known else "unknown"
        ),
        "embedded_keys": keys,
        "references": references,
        "reported_exposed_references": reported_exposed,
        "upgrade_control": control,
        "notes": notes,
        "human_review_required": bool(reasons),
        "review_reasons": reasons,
    }


def build_inventory(scan: dict) -> dict:
    """Normalize observed PQscan v0.3.3 report fields without re-rating them."""
    if not isinstance(scan, dict) or "programs" not in scan:
        raise ValueError("PQscan input must be an object containing a programs array")
    programs = [
        _program(record, index)
        for index, record in enumerate(_records(scan["programs"], "programs"))
    ]
    ratings = dict.fromkeys(_RATINGS, 0)
    for program in programs:
        ratings[program["rating"]] += 1
    return {
        "schema_version": 1,
        "source": {"format": "pqscan", "meta": deepcopy(scan.get("meta"))},
        "summary": {
            "programs": len(programs),
            "ratings": ratings,
            "human_review_required": sum(p["human_review_required"] for p in programs),
        },
        "programs": programs,
        "limitations": [
            "Scanner ratings are static observations; none detected does not mean safe.",
            "A reference, including a reported exposed reference, is not a proven dependency.",
            "Upgrade control is scanner-reported, not independently verified.",
        ],
    }
