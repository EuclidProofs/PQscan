import MigrationGuard

open MigrationGuard

private def demo : Policy Nat where
  -- Key 4 is deliberately both legacy and designated for recovery.
  isLegacy k := (k == 1) || (k == 4)
  isRecovery k := (k == 3) || (k == 4)
  legacyAllows _ _ := true
  replacementAllows k a := (k == 2 && decide (a = .transfer)) || (k == 3) || (k == 4)

example : authorize demo (run .before [false, false]) 1 (.routine .transfer) true = true := by decide
example : authorize demo (run .before [false, true, false]) 1 (.routine .transfer) true = false := by decide
example : authorize demo .after 2 (.routine .transfer) true = true := by decide
example : authorize demo .after 2 (.routine .configure) true = false := by decide
example : authorize demo .after 2 (.routine .transfer) false = false := by decide
example : authorize demo .after 3 .recover true = true := by decide
example : authorize demo .after 3 (.routine .transfer) true = false := by decide
example : authorize demo .after 4 .recover true = false := by decide
example : authorize demo .after 4 (.routine .transfer) true = false := by decide
example : authorize demo .after 5 .recover true = false := by decide

#print axioms cutover_requires_approval
#print axioms after_is_absorbing
#print axioms invalid_signature_denied
#print axioms legacy_denied_after_cutover
#print axioms legacy_denied_after_any_trace
#print axioms replacement_permissions_exact
#print axioms recovery_permissions_exact
#print axioms recovery_available
#print axioms recovery_cannot_authorize_routine
