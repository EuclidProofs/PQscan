# Euclid Migration Guard

An offline toolkit for teams reviewing a Solana program's cryptographic migration. It organizes an existing PQscan report, checks release declarations against an independently approved policy, and evaluates recorded migration rehearsal results. It does not scan binaries, execute a rehearsal, connect to Solana, sign, deploy, publish, or verify anything on-chain.

## Quickstart

Requires Python 3.10 or later. No dependencies or installers. From the extracted folder:

```sh
python3 guard.py inventory examples/pqscan.json
python3 guard.py gate examples/baseline.json examples/candidate.json examples/policy.json
python3 guard.py rehearse examples/plan.json examples/observations.json
python3 -m unittest discover -s tests -v
```

All examples are synthetic. `DEMO_PROGRAM`, the repeated-character digests, and the `demo:` evidence labels are demonstrations, not Solana keys, artifact measurements, or attestations. `rehearse` checks results supplied to it; it does not generate test results. `migration` is an alias for `rehearse`.

To see intentional policy blocks (each exits **2**):

```sh
python3 guard.py gate examples/baseline.json examples/candidate.json examples/policy.json --observed examples/observed_mismatch.json
python3 guard.py rehearse examples/plan.json examples/observations_over_budget.json
```

| Exit | Meaning |
| --- | --- |
| 0 | Report generated or declared evidence passed. An inventory report is not a pass/fail decision. |
| 1 | Invalid arguments, unreadable file, malformed JSON, or invalid input shape. |
| 2 | Valid input was evaluated and blocked by gate or rehearsal checks. |

Reports are JSON on stdout; input errors are JSON on stderr. Inputs must be local UTF-8 JSON object files no larger than 32 MiB; duplicate members and nonfinite numbers are rejected. The commands do not change inputs. Redirect stdout if you want to keep a report. Reports can include supplied program identifiers, findings or evidence labels; inspect them before sharing.

## 1. Inventory

`inventory SCAN.json` reads the existing PQscan v0.3.3 JSON envelope, `meta` and `programs`. It keeps original scanner ratings, findings and their reach details, reported upgrade controls, embedded keys, and references. Review flags prioritize human verification; a scanner rating of `none detected` does not mean safe, and a reference does not prove a live dependency. Do not equate missing or failed scan coverage with an empty set of signals.

For real use, bring existing authorized scanner exports for your baseline and candidate. Confirm the program and artifact digest for each export using separate trusted records. Review the static findings and enter the resulting signal lists, program IDs, digests and authorities in the two gate snapshots. Then run the gate against a separately approved policy. The inventory cannot make or authenticate those snapshots, and it does not bind a report to a binary.

## 2. Release gate

`gate BASELINE.json CANDIDATE.json POLICY.json [--observed OBSERVED.json]` compares declarations. Baseline, candidate, and optional observed files each use exactly these members:

| Snapshot member | Meaning |
| --- | --- |
| `program_id` | Nonempty program identifier. |
| `artifact_sha256` | 64 hexadecimal characters for the release artifact's SHA-256 digest. |
| `upgrade_authority` | Nonempty authority identifier, or explicit JSON `null` to declare no upgrade authority. |
| `signals` | Array of distinct nonempty signal strings, carried in from independently reviewed evidence. |

Policy members are `program_id`, `approved_candidate_sha256`, `expected_upgrade_authority` (nonempty string or explicit `null`), and optional `approved_new_signals` (defaults to empty). Use a previously reviewed baseline and a policy approved separately from the candidate. The gate checks declared program identity, candidate digest and authority against the policy, and blocks newly added signals unless explicitly allowed. Review removed signals too: their absence does not prove the underlying risk was removed.

With no `--observed`, the post-deploy comparison is `not_requested`. With it, this is a comparison of the supplied identifiers, digest, and authority to the expected values, not a live check. Obtain observed data separately from a trusted source; copying the candidate into the observed file proves nothing. The tool does not hash a binary, authenticate evidence or test cryptographic migration safety.

## 3. Migration rehearsal

`rehearse PLAN.json OBSERVATIONS.json` checks caller-provided rehearsal evidence. Both files declare `candidate` with `program` and `artifact_sha256`. The plan supplies `limits` (`compute_units`, `transaction_bytes`) and `test_cases`; observations supply `test_results`.

| Plan scenarios | Expected outcome |
| --- | --- |
| `new_path` | `allowed` |
| `legacy_after_cutover` | `denied` |
| `recovery` | `available` |
| `resource_limits` | `within_limits` |

Each test case has a `case_id`, `scenario` and `expected_outcome`. Each result has a matching `case_id`, `outcome` and `evidence_ref`. The resource-limits case requires measured integer `compute_units` and `transaction_bytes` within the plan's limits. The checker compares candidate identity, coverage, outcomes, and resource numbers. Leaving out a planned result, even if the remaining results pass, blocks the rehearsal. It never follows, opens, authenticates or proves the contents of an `evidence_ref`. The example labels deliberately do not refer to actual files.

## Before relying on the output

These are three separate checks. They do not automatically bind an inventory to a digest, verify that files came from authorized reviewers, enforce CI, or prove that a deployment matches the approved build. Keep trusted external measurements and approvals separate from candidate inputs. Run authorized rehearsals outside this toolkit, record their results, and have a reviewer read the underlying evidence before any release decision. A gate pass or rehearsal `ALLOW` is consistency of supplied declarations only.
