import Spec

/-! The ring of 128 words both windows keep, as the set of counters it stands for. -/

open Aeneas Aeneas.Std

namespace Ring

abbrev Words := Array U64 128#usize

theorem runs {α : Type} {m : Result α} {p : α → Prop} (h : WP.spec m p) : ∃ a, m = .ok a ∧ p a := by
  cases m <;> simp_all

theorem set_get (ring : Words) (i : Usize) (w : U64) (j : ℕ) (hi : i.val < 128) :
    (ring.set i w).val[j]! = if i.val = j then w else ring.val[j]! := by
  have hlen : ring.val.length = 128 := by simp
  rw [Array.set_val_eq]
  simp only [List.getElem!_eq_getElem?_getD, List.getElem?_set, hlen, hi, ite_true]
  split <;> rfl

theorem unset_iff (word bit both : U64) (n : ℕ) (hb : bit.val = 2 ^ n)
    (h : both.val = (word &&& bit).val) : both = 0#u64 ↔ ¬word.val.testBit n = true := by
  have h0 : both = 0#u64 ↔ both.val = 0 := by constructor <;> intro h <;> scalar_tac
  rw [h0, h, UScalar.val_and, hb, Nat.and_two_pow]
  cases word.val.testBit n <;> simp

theorem one_shl {i : ℕ} (hi : i < 64) : 1 <<< i % U64.size = 2 ^ i := by
  have : U64.size = 2 ^ 64 := by simp [U64.size, U64.numBits]
  rw [this, Nat.one_shiftLeft, Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hi)]

theorem cast_index {x : U64} {i : Usize} (h : i = UScalar.cast .Usize x) (hx : x.val < 128) :
    i.val = x.val := by
  rw [h, UScalar.cast_val_eq, Nat.mod_eq_of_lt]
  have := Usize.max_def
  scalar_tac

/-- The bit of counter `c`. -/
def has (ring : Words) (c : ℕ) : Prop := (ring.val[c / 64 % 128]!).val.testBit (c % 64) = true

/-- `ring` and `last` stand for `seen`: in the 128 blocks up to that of `last`, a bit is set for
the counters in `seen` alone. -/
structure Holds (last : ℕ) (ring : Words) (seen : Finset ℕ) : Prop where
  newest : ∀ s ∈ seen, s ≤ last
  taken : last = 0 ∨ last ∈ seen
  bits : ∀ c, c / 64 ≤ last / 64 → last / 64 < c / 64 + 128 → (has ring c ↔ c ∈ seen)

open scoped Classical in
/-- `after` is `ring` with the `n` blocks after block `start` zeroed. -/
def Cleared (ring after : Words) (start n : ℕ) : Prop :=
  ∀ i < 128, after.val[i]! = if ∃ k, 1 ≤ k ∧ k ≤ n ∧ (start + k) % 128 = i then 0#u64 else ring.val[i]!

theorem Cleared.zero (ring : Words) (start : ℕ) : Cleared ring ring start 0 := by
  intro i _
  rw [ite_eq_right]
  rintro ⟨k, h1, h2, _⟩
  omega

theorem Cleared.step {ring after : Words} {start n : ℕ} (h : Cleared ring after start n) (i : Usize)
    (hi : i.val = (start + (n + 1)) % 128) :
    Cleared ring (after.set i 0#u64) start (n + 1) := by
  intro j hj
  rw [set_get _ _ _ _ (by omega)]
  by_cases hij : i.val = j
  · subst hij
    rw [ite_eq_left rfl, ite_eq_left ⟨n + 1, by omega, le_refl _, hi.symm⟩]
  · rw [ite_eq_right hij, h j hj]
    congr 1
    apply propext
    constructor
    · rintro ⟨k, h1, h2, h3⟩; exact ⟨k, h1, by omega, h3⟩
    · rintro ⟨k, h1, h2, h3⟩
      refine ⟨k, h1, ?_, h3⟩
      rcases Nat.lt_or_ge n k with hk | hk
      · have : k = n + 1 := by omega
        subst this; omega
      · exact hk

/-- After the blocks between are zeroed, the window may move up to a newer counter. -/
theorem Holds.advance {last next : ℕ} {ring after : Words} {seen : Finset ℕ}
    (h : Holds last ring seen) (hlt : last < next)
    (hc : Cleared ring after (last / 64) (min (next / 64 - last / 64) 128)) :
    ∀ c, c / 64 ≤ next / 64 → next / 64 < c / 64 + 128 → (has after c ↔ c ∈ seen) := by
  intro c hle hwin
  unfold has
  rw [hc _ (Nat.mod_lt _ (by omega))]
  by_cases hold : c / 64 ≤ last / 64
  · rw [ite_eq_right, ← h.bits c hold (by omega)]
    · rfl
    · rintro ⟨k, h1, h2, h3⟩
      omega
  · rw [ite_eq_left ⟨(c / 64 - last / 64 - 1) % 128 + 1, by omega, by omega, by omega⟩]
    have : c ∉ seen := fun hs => by have := h.newest c hs; omega
    simp [this]

/-- Two counters of one window share a bit only when they are the same. -/
theorem same_bit {c d last : ℕ} (hc : c / 64 ≤ last / 64) (hc' : last / 64 < c / 64 + 128)
    (hd : d / 64 ≤ last / 64) (hd' : last / 64 < d / 64 + 128)
    (hb : c / 64 % 128 = d / 64 % 128) (h : c % 64 = d % 64) : c = d := by omega

/-- Setting the bit of a counter in the window adds it to the set. -/
theorem Holds.insert {last c : ℕ} {ring : Words} {seen : Finset ℕ}
    (newest : ∀ s ∈ seen, s ≤ last) (hlast : last = 0 ∨ last ∈ seen ∨ last = c)
    (bits : ∀ d, d / 64 ≤ last / 64 → last / 64 < d / 64 + 128 → (has ring d ↔ d ∈ seen))
    (hle : c ≤ last) (hwin : last / 64 < c / 64 + 128) (i : Usize) (hi : i.val = c / 64 % 128)
    (w : U64) (hw : w.val = (ring.val[c / 64 % 128]!).val ||| 2 ^ (c % 64)) :
    Holds last (ring.set i w) (insert c seen) where
  newest s hs := by
    rcases Finset.mem_insert.mp hs with rfl | hs
    · exact hle
    · exact newest s hs
  taken := by
    rcases hlast with h | h | h
    · exact .inl h
    · exact .inr (Finset.mem_insert_of_mem h)
    · exact .inr (h ▸ Finset.mem_insert_self _ _)
  bits d hd hd' := by
    rw [Finset.mem_insert, ← bits d hd hd']
    unfold has
    rw [set_get _ _ _ _ (by omega)]
    by_cases hb : c / 64 % 128 = d / 64 % 128
    · rw [ite_eq_left (hi.trans hb), ← hb, hw, Nat.testBit_or, Nat.testBit_two_pow]
      have := @same_bit d c last hd hd' (by omega) hwin hb.symm
      simp only [Bool.or_eq_true, decide_eq_true_eq]
      constructor
      · rintro (h | h)
        · exact .inr h
        · exact .inl (this h.symm)
      · rintro (rfl | h)
        · exact .inr rfl
        · exact .inl h
    · rw [ite_eq_right (hi ▸ hb)]
      have : d ≠ c := by rintro rfl; exact hb rfl
      simp [this]

/-- What both windows do last: read the word of `c`, set its bit and answer whether it was unset. -/
theorem mark {last c : ℕ} {ring : Words} {seen : Finset ℕ}
    (newest : ∀ s ∈ seen, s ≤ last) (taken : last = 0 ∨ last ∈ seen ∨ last = c)
    (bits : ∀ d, d / 64 ≤ last / 64 → last / 64 < d / 64 + 128 → (has ring d ↔ d ∈ seen))
    (hle : c ≤ last) (hwin : last ≤ c + Spec.reach) (i : Usize) (hi : i.val = c / 64 % 128)
    (old bit both next : U64) (hold : old = ring.val[c / 64 % 128]!) (hbit : bit.val = 2 ^ (c % 64))
    (hboth : both.val = (old &&& bit).val) (hnext : next.val = (old ||| bit).val) :
    (both = 0#u64 ↔ c ∉ seen) ∧ Holds last (ring.set i next) (insert c seen) := by
  have hw : last / 64 < c / 64 + 128 := by unfold Spec.reach at hwin; omega
  constructor
  · rw [unset_iff old bit both _ hbit hboth, ← bits c (by omega) hw, hold]
    rfl
  · exact Holds.insert newest taken bits hle hw i hi next
      (by rw [hnext, UScalar.val_or, hbit, hold])

theorem zeros (i : ℕ) (hi : i < 128) : (Array.repeat 128#usize 0#u64).val[i]! = 0#u64 := by
  rw [Array.repeat_val, List.getElem!_eq_getElem?_getD, List.getElem?_replicate_of_lt (by simpa using hi)]
  rfl

theorem Holds.empty : Holds 0 (Array.repeat 128#usize 0#u64) ∅ where
  newest s hs := absurd hs (Finset.notMem_empty s)
  taken := .inl rfl
  bits c _ _ := by
    unfold has
    rw [zeros _ (Nat.mod_lt _ (by omega))]
    simp

/-- What is in reach of the newest counter is in reach of all, and lies in the 128 blocks. -/
theorem Holds.reach {last : ℕ} {ring : Words} {seen : Finset ℕ} (h : Holds last ring seen) (c : ℕ) :
    (∀ s ∈ seen, s ≤ c + Spec.reach) ↔ last ≤ c + Spec.reach := by
  constructor
  · intro hs
    rcases h.taken with h | h
    · omega
    · exact hs _ h
  · intro hl s hs
    exact (h.newest s hs).trans hl

end Ring
