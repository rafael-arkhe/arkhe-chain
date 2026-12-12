(set-logic QF_BV)
(declare-const x (_ BitVec 8))
(declare-const y (_ BitVec 8))

; Addition in GF(2^8) is bitwise XOR
(define-fun gf_add ((a (_ BitVec 8)) (b (_ BitVec 8))) (_ BitVec 8)
  (bvxor a b))

; Verify associativity: (x + y) + x = y
(assert (not (= (gf_add (gf_add x y) x) y)))
(check-sat)
(exit)
