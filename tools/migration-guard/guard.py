"""Offline release-check command line for Euclid Migration Guard."""

import argparse
import json
import math
import sys
from pathlib import Path


INPUT_LIMIT = 32 * 1024 * 1024


class InputError(ValueError):
    """The supplied file or document is not a usable input."""


class GuardParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(1, json.dumps({"status": "ERROR", "error": message}) + "\n")


def unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate JSON object member")
        result[key] = value
    return result


def finite_number(token):
    number = float(token)
    if not math.isfinite(number):
        raise InputError("nonfinite JSON number")
    return number


def invalid_constant(_token):
    raise InputError("nonfinite JSON number")


def read_object(path, label):
    try:
        # Opening by pathname is intentional, but this CLI only accepts local
        # files. Do not follow a supplied URL or consume a pipe/device.
        source = Path(path)
        if not source.is_file():
            raise InputError("expected a local regular file")
        with source.open("rb") as stream:
            raw = stream.read(INPUT_LIMIT + 1)
        if len(raw) > INPUT_LIMIT:
            raise InputError("input exceeds 32 MiB")
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_members,
            parse_float=finite_number,
            parse_constant=invalid_constant,
        )
        if not isinstance(document, dict):
            raise InputError("expected a JSON object at the root")
        return document
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        # Avoid echoing raw filenames, leaked input content, or stack traces
        # when the problem is ordinary invalid input.
        message = str(exc) if isinstance(exc, InputError) else None
        if isinstance(exc, json.JSONDecodeError):
            message = f"invalid JSON at line {exc.lineno}, column {exc.colno}"
        raise InputError(f"{label}: {message or 'could not read JSON object'}") from exc


def parser():
    cli = GuardParser(
        description="Summarize and validate supplied offline evidence. No network or on-chain verification."
    )
    actions = cli.add_subparsers(dest="action", required=True)

    inventory = actions.add_parser("inventory", help="summarize an existing scanner JSON report")
    inventory.add_argument("scan", metavar="SCAN.json")

    gate = actions.add_parser("gate", help="compare two declared release snapshots against a policy")
    gate.add_argument("baseline", metavar="BASELINE.json")
    gate.add_argument("candidate", metavar="CANDIDATE.json")
    gate.add_argument("policy", metavar="POLICY.json")
    gate.add_argument("--observed", metavar="OBSERVED.json", help="optional, externally acquired snapshot")

    migration = actions.add_parser(
        "rehearse", aliases=["migration"], help="check supplied migration rehearsal results"
    )
    migration.add_argument("plan", metavar="PLAN.json")
    migration.add_argument("observations", metavar="OBSERVATIONS.json")
    return cli


def dump(result):
    return json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False, sort_keys=True)


def rehearsal_exit(result):
    # Missing/mismatched evidence for a valid plan is a policy block. Top-level
    # shape, record identities, and nonnumeric/absent budget caps are input errors.
    schema_codes = {
        "invalid_plan", "invalid_observations", "invalid_plan_candidate",
        "invalid_observed_candidate", "invalid_test_cases", "invalid_test_results",
        "invalid_case_id", "duplicate_case_id", "invalid_resource_limit",
    }
    schema_errors = [
        item["message"] for item in result["findings"] if item["code"] in schema_codes
    ]
    if schema_errors:
        raise InputError(" ".join(dict.fromkeys(schema_errors)))
    status = result.get("status")
    if status == "ALLOW":
        return 0
    if status == "DENY":
        return 2
    raise RuntimeError("decision module returned an unsupported status")


def gate_exit(result):
    schema_codes = {"invalid_baseline", "invalid_candidate", "invalid_policy", "invalid_observed"}
    schema_errors = [
        blocker["detail"]
        for phase in ("preflight", "post_deploy")
        for blocker in result[phase]["blockers"]
        if blocker["code"] in schema_codes
    ]
    if schema_errors:
        raise InputError(" ".join(schema_errors))
    if result.get("ok") is True:
        return 0
    if result.get("ok") is False:
        return 2
    raise RuntimeError("gate module did not return a decision")


def run(args):
    if args.action == "inventory":
        from inventory import build_inventory

        return build_inventory(read_object(args.scan, "scan")), 0
    if args.action == "gate":
        from gate import evaluate_release

        baseline = read_object(args.baseline, "baseline")
        candidate = read_object(args.candidate, "candidate")
        policy = read_object(args.policy, "policy")
        observed = read_object(args.observed, "observed") if args.observed is not None else None
        result = evaluate_release(baseline, candidate, policy, observed)
        return result, gate_exit(result)
    from migration import evaluate_migration

    plan = read_object(args.plan, "plan")
    observations = read_object(args.observations, "observations")
    result = evaluate_migration(plan, observations)
    return result, rehearsal_exit(result)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        result, code = run(args)
        serialized = dump(result)
    except ValueError as exc:
        print(dump({"status": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 1
    print(serialized)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
