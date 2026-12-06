import Init

/-!
A policy model for one signing cutover. Key classification, signature
validity, and cutover approval are supplied by the caller. No cryptographic
algorithm, account layout, or live Solana program is modeled here.
-/
namespace MigrationGuard

inductive Phase where
  | before
  | after
  deriving DecidableEq, Repr

inductive RoutineAction where
  | transfer
  | configure
  deriving DecidableEq, Repr

inductive Action where
  | routine (action : RoutineAction)
  | recover
  deriving DecidableEq, Repr

structure Policy (Key : Type) where
  isLegacy : Key → Bool
  isRecovery : Key → Bool
  legacyAllows : Key → RoutineAction → Bool
  replacementAllows : Key → RoutineAction → Bool

/-- An approved cutover is irreversible in this model. -/
def step (phase : Phase) (cutoverApproved : Bool) : Phase :=
  if cutoverApproved then .after else phase

def run (phase : Phase) (approvals : List Bool) : Phase :=
  match approvals with
  | [] => phase
  | approved :: rest => run (step phase approved) rest

/--
A true signature flag is not sufficient. In the new phase, legacy takes
precedence over every other role, and recovery keys are recovery-only.
-/
def authorize {Key : Type} (p : Policy Key) (phase : Phase)
    (key : Key) (action : Action) (signatureValid : Bool) : Bool :=
  signatureValid &&
    (match phase, action with
    | .before, .routine a => p.isLegacy key && p.legacyAllows key a
    | .before, .recover => false
    | .after, .routine a =>
        !p.isLegacy key && (!p.isRecovery key && p.replacementAllows key a)
    | .after, .recover => !p.isLegacy key && p.isRecovery key)

/-- Approval, rather than a routine event, changes the phase. -/
theorem cutover_requires_approval (approved : Bool) :
    step .before approved = .after ↔ approved = true := by
  cases approved <;> simp [step]

/-- Every trace starting after cutover stays after cutover. -/
theorem after_is_absorbing (approvals : List Bool) :
    run .after approvals = .after := by
  induction approvals with
  | nil => rfl
  | cons approved rest ih =>
    cases approved <;> simpa [run, step] using ih

/-- No modeled action accepts an invalid signature. -/
theorem invalid_signature_denied {Key : Type} (p : Policy Key)
    (phase : Phase) (key : Key) (action : Action) :
    authorize p phase key action false = false := by
  cases phase <;> cases action <;> rfl

/-- Legacy retirement covers both ordinary actions and recovery. -/
theorem legacy_denied_after_cutover {Key : Type} (p : Policy Key) (key : Key)
    (action : Action) (signatureValid : Bool) (legacy : p.isLegacy key = true) :
    authorize p .after key action signatureValid = false := by
  cases action <;> simp [authorize, legacy]

/-- Later cutover approval inputs cannot reactivate legacy signing. -/
theorem legacy_denied_after_any_trace {Key : Type} (p : Policy Key) (key : Key)
    (action : Action) (signatureValid : Bool) (approvals : List Bool)
    (legacy : p.isLegacy key = true) :
    authorize p (run .after approvals) key action signatureValid = false := by
  rw [after_is_absorbing]
  exact legacy_denied_after_cutover p key action signatureValid legacy

/-- Exact ordinary permissions after cutover: neither defaults nor recovery can expand them. -/
theorem replacement_permissions_exact {Key : Type} (p : Policy Key) (key : Key)
    (action : RoutineAction) (signatureValid : Bool) :
    authorize p .after key (.routine action) signatureValid = true ↔
      signatureValid = true ∧ p.isLegacy key = false ∧
        p.isRecovery key = false ∧ p.replacementAllows key action = true := by
  simp [authorize, Bool.and_eq_true]

/-- The modeled recovery action accepts exactly verified, nonlegacy recovery keys. -/
theorem recovery_permissions_exact {Key : Type} (p : Policy Key) (key : Key)
    (signatureValid : Bool) :
    authorize p .after key .recover signatureValid = true ↔
      signatureValid = true ∧ p.isLegacy key = false ∧ p.isRecovery key = true := by
  simp [authorize, Bool.and_eq_true]

/-- A configured, nonlegacy recovery key remains usable with a valid signature. -/
theorem recovery_available {Key : Type} (p : Policy Key) (key : Key)
    (nonlegacy : p.isLegacy key = false) (configured : p.isRecovery key = true) :
    authorize p .after key .recover true = true := by
  simp [authorize, nonlegacy, configured]

/-- Recovery credentials cannot authorize routine actions even if configured for them. -/
theorem recovery_cannot_authorize_routine {Key : Type} (p : Policy Key) (key : Key)
    (action : RoutineAction) (signatureValid : Bool) (configured : p.isRecovery key = true) :
    authorize p .after key (.routine action) signatureValid = false := by
  simp [authorize, configured]

end MigrationGuard
