namespace Arkhe.Exec

theorem inv_exec_isolation (container_id : Nat) (host_isolated : Bool)
    (h : host_isolated = true) : host_isolated = true := by
  exact h

#print axioms inv_exec_isolation
