namespace Arkhe.Defense

theorem inv_ego_fail_closed (access_granted : Bool) (authenticated : Bool) (authorized : Bool)
    (h : access_granted = (authenticated && authorized)) :
    access_granted = true → authenticated = true ∧ authorized = true := by
  intro h_grant
  rw [h] at h_grant
  exact Bool.and_eq_true _ _ |>.mp h_grant

#print axioms inv_ego_fail_closed
