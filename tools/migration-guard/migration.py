"""Check customer-declared migration results offline; do not resolve references."""
import re

REQUIRED = {
    "new_path": "allowed",
    "legacy_after_cutover": "denied",
    "recovery": "available",
    "resource_limits": "within_limits",
}
METRICS = ("compute_units", "transaction_bytes")


def _label(value):
    return isinstance(value, str) and bool(value) and value == value.strip() and value.isprintable()


def _identity(candidate):
    if not isinstance(candidate, dict):
        return None
    digest, program = candidate.get("artifact_sha256"), candidate.get("program")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest) or not _label(program):
        return None
    return digest.lower(), program


def _positive_int(value):
    return type(value) is int and value > 0


def evaluate_migration(plan: dict, observations: dict) -> dict:
    """An ALLOW records consistent declarations, not proof of an authentic run."""
    findings, checks = [], []

    def issue(code, message, case_id=None):
        finding = {"code": code, "message": message}
        if case_id is not None:
            finding["case_id"] = case_id
        findings.append(finding)

    def entries(document, field):
        values = document.get(field)
        if not isinstance(values, list):
            issue("invalid_" + field, f"{field} must be a list.")
            return {}
        indexed, duplicates = {}, set()
        for value in values:
            if not isinstance(value, dict) or not _label(value.get("case_id")):
                issue("invalid_case_id", f"Each entry in {field} must have a nonempty case_id.")
                continue
            case_id = value["case_id"]
            if case_id in indexed or case_id in duplicates:
                issue("duplicate_case_id", f"case_id must be unique in {field}.", case_id)
                duplicates.add(case_id)
                indexed.pop(case_id, None)
            else:
                indexed[case_id] = value
        return indexed

    if not isinstance(plan, dict):
        issue("invalid_plan", "Plan must be an object.")
        plan = {}
    if not isinstance(observations, dict):
        issue("invalid_observations", "Observations must be an object.")
        observations = {}

    expected = _identity(plan.get("candidate"))
    observed = _identity(observations.get("candidate"))
    if expected is None:
        issue("invalid_plan_candidate", "Plan must identify the program and artifact SHA-256.")
    if observed is None:
        issue("invalid_observed_candidate", "Observations must identify the program and artifact SHA-256.")
    if expected is not None and observed is not None and expected != observed:
        issue("candidate_mismatch", "Observations do not match the planned program and artifact.")
    bound = expected is not None and expected == observed

    limits = plan.get("limits")
    limits = limits if isinstance(limits, dict) else {}
    for metric in METRICS:
        if not _positive_int(limits.get(metric)):
            issue("invalid_resource_limit", f"Set a positive integer limit for {metric}.")

    cases = {}
    for case_id, definition in entries(plan, "test_cases").items():
        scenario = definition.get("scenario")
        if not isinstance(scenario, str) or scenario not in REQUIRED:
            issue("unknown_scenario", "Test case has an unrecognized scenario.", case_id)
        elif definition.get("expected_outcome") != REQUIRED[scenario]:
            issue("incorrect_expected_outcome", f"The {scenario} scenario must expect {REQUIRED[scenario]}.", case_id)
        else:
            cases[case_id] = scenario
    for scenario in REQUIRED:
        if scenario not in cases.values():
            issue("missing_required_scenario", f"Plan must include a valid {scenario} test case.")

    records = entries(observations, "test_results")
    for case_id in records:
        if case_id not in cases:
            issue("unplanned_test_result", "Result does not match a valid planned test case.", case_id)
    for case_id, scenario in cases.items():
        check = {"case_id": case_id, "scenario": scenario, "passed": False}
        checks.append(check)
        record = records.get(case_id)
        if record is None:
            issue("missing_test_result", "Required test result is missing.", case_id)
            continue
        start = len(findings)
        if record.get("outcome") != REQUIRED[scenario]:
            issue("outcome_mismatch", f"Observed outcome must be {REQUIRED[scenario]}.", case_id)
        evidence = record.get("evidence_ref")
        if _label(evidence):
            check["evidence_ref"] = evidence
        else:
            issue("missing_evidence_ref", "A nonempty evidence reference is required.", case_id)
        caps_valid = True
        for metric in METRICS:
            if scenario != "resource_limits" and metric not in record:
                continue
            value, maximum = record.get(metric), limits.get(metric)
            if not _positive_int(maximum):
                caps_valid = False
            if not _positive_int(value):
                issue("invalid_measurement", f"Provide a positive integer {metric} measurement.", case_id)
            elif _positive_int(maximum) and value > maximum:
                issue("resource_limit_exceeded", f"Measured {metric} exceeds its configured cap.", case_id)
        check["passed"] = bound and caps_valid and len(findings) == start

    ready = not findings
    return {"status": "ALLOW" if ready else "DENY", "ready": ready,
            "findings": findings, "checks": checks, "scope": "offline_declared_evidence"}
