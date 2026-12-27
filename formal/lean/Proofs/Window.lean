import Generated.Window
import Proofs.Ring

/-! The window of `modules/protocols/shadowsocks/src/window.rs`. -/

open Aeneas Aeneas.Std Result Aeneas.Std.WP
open Ring

namespace window

/-- Every packet id there is: 2022 sets no limit. -/
def limit : ℕ := 2 ^ 64

theorem word_bits : 1 <<< 6 % U64.size = 64 := one_shl (i := 6) (by omega)

@[local step]
theorem ring_spec : WINDOW_RING ⦃ r => r.val = 128 ⦄ := by
  unfold WINDOW_RING
  step as ⟨r, hr⟩
  rw [hr, one_shl (by omega)]
  norm_num

@[local step]
theorem size_spec : WINDOW_SIZE ⦃ r => r.val = Spec.reach ⦄ := by
  unfold WINDOW_SIZE WINDOW_BITS Spec.reach
  step as ⟨i, hi⟩
  step as ⟨i1, hi1⟩
  step as ⟨i2, hi2⟩
  have h2 : i2.val = 64 := hi2.trans word_bits
  have h1 : i1.val = 127 := by omega
  step as ⟨r, hr⟩
  rw [hr, h1, h2]

@[local step]
theorem mask_spec : WINDOW_MASK ⦃ r => r.val = 127 ⦄ := by
  unfold WINDOW_MASK
  step*

theorem low_bits (x m r : U64) (k : ℕ) (hm : m.val = 2 ^ k - 1) (hr : r.val = (x &&& m).val) :
    r.val = x.val % 2 ^ k := by
  rw [hr, UScalar.val_and, hm, Nat.and_two_pow_sub_one_eq_mod]

theorem mod_ring {x m r : U64} (hm : m.val = 127) (hr : r.val = (x &&& m).val) :
    r.val = x.val % 128 := low_bits x m r 7 hm hr

theorem mod_word {x m r : U64} (hm : m.val = 63) (hr : r.val = (x &&& m).val) :
    r.val = x.val % 64 := low_bits x m r 6 hm hr

@[local step]
theorem sub_spec (x y : U64) :
    lift (core.num.U64.saturating_sub x y) ⦃ r => r.val = x.val - y.val ⦄ := by
  simp only [lift, WP.spec_ok, core.num.U64.saturating_sub, UScalar.saturating_sub, UScalar.val, Nat.zero_max]
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt]
  exact (Nat.sub_le _ _).trans_lt x.bv.isLt

@[local step]
theorem clear_spec (ring : Words) (index diff : U64)
    (hc : index.val < 2 ^ 63) :
    Window.add_loop { start := 0#u64, «end» := diff } ring index
      ⦃ after => Cleared ring after index.val diff.val ⦄ := by
  unfold Window.add_loop
  apply loop.spec_decr_nat
    (measure := fun s => diff.val - s.1.start.val)
    (inv := fun s => s.1.«end» = diff ∧ s.1.start.val ≤ diff.val ∧ s.2.2.val < 2 ^ 63 ∧
      s.2.2.val % 128 = (index.val + s.1.start.val) % 128 ∧
      Cleared ring s.2.1 index.val s.1.start.val)
  · rintro ⟨it, a, at'⟩ ⟨h1, h2, h3, h4, h5⟩
    dsimp only at *
    unfold Window.add_loop.body
    step as ⟨o, it', ho, he⟩
    split at ho
    · obtain ⟨rfl, hs⟩ := ho
      dsimp only
      step as ⟨i, hi⟩
      step as ⟨m, hm⟩
      step as ⟨j, hj⟩
      have hj := mod_ring (by omega) hj
      step as ⟨i2, hi2⟩
      have hi2 := cast_index hi2 (by omega)
      step as ⟨a1, ha1⟩
      refine ⟨he.trans h1, by rw [h1] at *; omega, by omega, by omega, ?_, by rw [h1] at *; omega⟩
      rw [hs, ha1]
      exact h5.step i2 (by omega)
    · obtain ⟨rfl, hs⟩ := ho
      simp only [WP.spec_ok]
      have : it.start.val = diff.val := by rw [h1] at *; omega
      exact this ▸ h5
  · exact ⟨rfl, by simp, hc, by simp, by simpa using Cleared.zero _ _⟩

@[local step]
theorem check_spec (w : Window) (c : U64) (seen : Finset ℕ) (h : Holds w.last.val w.ring seen) :
    w.check c ⦃ new => new = true ↔ Spec.Fresh limit seen c.val ⦄ := by
  have hlim : c.val < limit := by unfold limit; scalar_tac
  unfold Window.check
  simp only [WINDOW_BITS]
  split
  · simp only [WP.spec_ok, true_iff]
    exact ⟨hlim, fun hs => by have := h.newest _ hs; scalar_tac,
      fun s hs => by have := h.newest _ hs; scalar_tac⟩
  · have hle : c.val ≤ w.last.val := by scalar_tac
    step as ⟨back, hback⟩
    step as ⟨far, hfar⟩
    split
    · simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
      rintro ⟨-, -, hr⟩
      have := (h.reach _).mp hr
      scalar_tac
    · have hr : w.last.val ≤ c.val + Spec.reach := by scalar_tac
      step as ⟨i2, hi2⟩
      step as ⟨m, hm⟩
      step as ⟨block, hblock⟩
      have hblock := mod_ring (by omega) hblock
      step as ⟨i4, hi4⟩
      have hi4 : i4.val = 64 := hi4.trans word_bits
      step as ⟨i5, hi5⟩
      step as ⟨bit, hbit⟩
      have hbit := mod_word (by omega) hbit
      step as ⟨i6, hi6⟩
      have hi6 := cast_index hi6 (by omega)
      step as ⟨i7, hi7⟩
      step as ⟨i8, hi8⟩
      step as ⟨i9, hi9⟩
      have hu := unset_iff i8 1#u64 i9 0 rfl hi9
      have hb := h.bits c.val (by omega) (by unfold Spec.reach at hr; omega)
      have hw : i7 = w.ring.val[c.val / 64 % 128]! := by
        rw [hi7, ← getElem!_pos]; congr 1; omega
      unfold has at hb
      rw [← hw] at hb
      rw [hi8, Nat.testBit_shiftRight, Nat.add_zero, hbit, hb] at hu
      simp only [decide_eq_true_eq]
      rw [hu]
      exact ⟨fun hn => ⟨hlim, hn, (h.reach _).mpr hr⟩, fun hf => hf.2.1⟩

/-- An id is added when it was found new, or first to a window that is empty. -/
@[local step]
theorem add_spec (w : Window) (c : U64) (seen : Finset ℕ) (h : Holds w.last.val w.ring seen)
    (hr : w.last.val ≤ c.val + Spec.reach) :
    w.add c ⦃ w' => Holds w'.last.val w'.ring (insert c.val seen) ⦄ := by
  unfold Window.add
  simp only [WINDOW_BITS]
  step as ⟨block, hblock⟩
  have hb : block.val = c.val / 64 := by rw [hblock, Nat.shiftRight_eq_div_pow]
  split
  · have hlt : w.last.val < c.val := by scalar_tac
    step as ⟨lb, hlb⟩
    have hl : lb.val = w.last.val / 64 := by rw [hlb, Nat.shiftRight_eq_div_pow]
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    step as ⟨diff, hdiff⟩
    have hd : diff.val = min (c.val / 64 - w.last.val / 64) 128 := by
      rw [hdiff, ← hb, ← hl]; simp [hi, hi1]
    step as ⟨a, ha⟩
    step as ⟨m, hm⟩
    step as ⟨i3, hi3⟩
    have hi3 := mod_ring (by omega) hi3
    step as ⟨block1, hb1⟩
    have hb1 := cast_index hb1 (by omega)
    step as ⟨i4, hi4⟩
    have hi4 : i4.val = 64 := hi4.trans word_bits
    step as ⟨i5, hi5⟩
    step as ⟨bit, hbit⟩
    have hbit := mod_word (by omega) hbit
    step as ⟨i6, hi6⟩
    step as ⟨old, hold⟩
    step as ⟨i8, hi8⟩
    step as ⟨a1, ha1⟩
    subst ha1
    exact (mark (fun s hs => (h.newest s hs).trans hlt.le) (.inr (.inr rfl))
      (h.advance hlt (by rw [← hd, ← hl]; exact ha)) le_rfl (by omega) block1 (by omega)
      old i6 (old &&& i6) i8 (by rw [hold, ← getElem!_pos]; congr 1; omega)
      (by rw [hi6, hbit, one_shl (by omega)]) rfl hi8).2
  · have hle : c.val ≤ w.last.val := by scalar_tac
    step as ⟨m, hm⟩
    step as ⟨i3, hi3⟩
    have hi3 := mod_ring (by omega) hi3
    step as ⟨block1, hb1⟩
    have hb1 := cast_index hb1 (by omega)
    step as ⟨i4, hi4⟩
    have hi4 : i4.val = 64 := hi4.trans word_bits
    step as ⟨i5, hi5⟩
    step as ⟨bit, hbit⟩
    have hbit := mod_word (by omega) hbit
    step as ⟨i6, hi6⟩
    step as ⟨old, hold⟩
    step as ⟨i8, hi8⟩
    step as ⟨a1, ha1⟩
    subst ha1
    exact (mark h.newest (h.taken.imp_right .inl) h.bits hle hr block1 (by omega)
      old i6 (old &&& i6) i8 (by rw [hold, ← getElem!_pos]; congr 1; omega)
      (by rw [hi6, hbit, one_shl (by omega)]) rfl hi8).2

theorem run_spec (ids : List (U64 × Bool)) (w : Window) (seen : Finset ℕ)
    (h : Holds w.last.val w.ring seen) :
    Spec.shadowsocks w ids = ok (Spec.answers limit seen (ids.map fun (id, record) => (id.val, record))) := by
  induction ids generalizing w seen with
  | nil => rfl
  | cons head ids ih =>
    obtain ⟨id, record⟩ := head
    obtain ⟨new, hrun, hnew⟩ := runs (check_spec w id seen h)
    simp only [Spec.shadowsocks, hrun, bind_ok, List.map_cons, Spec.answers]
    by_cases hadd : Spec.Fresh limit seen id.val ∧ record = true
    · obtain ⟨w', hw', hh⟩ := runs (add_spec w id seen h ((h.reach _).mp hadd.1.2.2))
      have := ih w' _ hh
      simp_all
    · have := ih w _ h
      cases new <;> cases record <;> simp_all

theorem correct : Spec.Shadowsocks := fun ids => by
  unfold Window.Insts.CoreDefaultDefault.default
  simp only [bind_ok]
  exact run_spec ids _ ∅ Holds.empty

end window
