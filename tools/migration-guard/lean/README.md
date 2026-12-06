# Lean 4 cutover model

This offline model formalizes signing authority during a migration. It is
independent of the PQscan binary and of the Python evidence checks.

- **Legacy signing:** Once cutover is approved, legacy keys cannot authorize
  any modeled action, even if they also appear in a different role.
- **Replacement signing:** A valid replacement key can perform only the
  routine actions assigned to it.
- **Recovery:** A valid, configured nonlegacy recovery key can request
  recovery but cannot authorize routine actions.
- **Cutover:** The modeled phase cannot return to its pre-cutover state.

## Check the proofs

With the pinned [Lean toolchain](https://lean-lang.org/getting-started/)
installed, run from the repository root:

```sh
bash tools/migration-guard/lean/check.sh
```

The check builds the Lean module and checks ten synthetic examples and nine
theorem dependency reports. Lean 4.36.0 is pinned; there are no Lake package
dependencies. The audited theorems use only standard Lean `propext` where
listed. The same check runs in the dedicated GitHub Actions workflow for
changes to this directory or the workflow itself.

## Assumptions and limits

The model takes key classification, policy permissions, signature validity,
and cutover approval as inputs. It does not authenticate those inputs, model
Solana account layouts or replay, execute recovery, or establish that a
deployed implementation conforms. Recovery authorization is not a guarantee
that recovery will succeed. The policy stays fixed in the modeled trace;
replacing a deployed verifier through a program upgrade is outside the model.
