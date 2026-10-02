namespace Arkhe.Invariants

theorem inv_ai_v_02_verified_boot (verified : Bool) (boot_allowed : Bool)
    (h : boot_allowed = verified) : boot_allowed = true ↔ verified = true := by
  constructor
  · intro h1
    rw [h] at h1
    exact h1
  · intro h2
    rw [h]
    exact h2

#print axioms inv_ai_v_02_verified_boot
