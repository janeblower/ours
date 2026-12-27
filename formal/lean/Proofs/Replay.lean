import Generated.Replay
import Proofs.Ring

/-! The window of `libs/wireguard/src/replay.rs`. -/

open Aeneas Aeneas.Std Result Aeneas.Std.WP
open Ring

namespace replay

/-- `REJECT_AFTER_MESSAGES`: 2^64 - 2^13 - 1. -/
def limit : ℕ := 2 ^ 64 - 2 ^ 13 - 1

@[local step]
theorem reject_spec : REJECT_AFTER_MESSAGES ⦃ r => r.val = limit ⦄ := by
  unfold REJECT_AFTER_MESSAGES limit
  step as ⟨i, hi⟩
  have : i.val = 2 ^ 13 := by rw [hi, one_shl (by omega)]
  have hm : U64.rMax = 2 ^ 64 - 1 := rfl
  step as ⟨r, hr⟩
  omega

@[local step]
theorem window_spec : WINDOW ⦃ r => r.val = Spec.reach ⦄ := by
  unfold WINDOW RING_BLOCKS BLOCK_BITS Spec.reach
  step*

@[local step]
theorem clear_spec (ring : Words) (current diff : U64) (hd : diff.val ≤ 128)
    (hc : current.val < 2 ^ 63) (iter : core.ops.range.RangeInclusive U64)
    (hs : iter.start = 1#u64) (he : iter.«end» = diff) (hx : iter.exhausted = false) :
    Window.accept_loop iter ring current ⦃ after => Cleared ring after current.val diff.val ⦄ := by
  unfold Window.accept_loop
  apply loop.spec_decr_nat
    (measure := fun s => if s.1.exhausted then 0 else diff.val + 1 - s.1.start.val)
    (inv := fun s => s.1.«end» = diff ∧
      (s.1.exhausted = true → Cleared ring s.2 current.val diff.val) ∧
      (s.1.exhausted = false → 1 ≤ s.1.start.val ∧ s.1.start.val ≤ diff.val + 1 ∧
        Cleared ring s.2 current.val (s.1.start.val - 1)))
  · rintro ⟨it, a⟩ ⟨h1, h2, h3⟩
    unfold Window.accept_loop.body
    simp only [RING_BLOCKS] at *
    step as ⟨o, it', ho⟩
    split at ho
    · rename_i hend
      obtain ⟨rfl, rfl⟩ := ho
      simp only [WP.spec_ok]
      cases hex : it'.exhausted
      · obtain ⟨_, _, h⟩ := h3 hex
        have : it'.start.val - 1 = diff.val := by simp [hex, h1] at hend; omega
        exact this ▸ h
      · exact h2 hex
    · rename_i hgo
      simp only [not_or, Bool.not_eq_true, not_lt, h1] at hgo
      obtain ⟨hex, hle⟩ := hgo
      obtain ⟨hge, _, h⟩ := h3 hex
      have hsome : o = some it.start := by split at ho <;> exact ho.1
      subst hsome
      dsimp only
      step as ⟨i, hi⟩
      step as ⟨i1, hi1⟩
      step as ⟨i2, hi2⟩
      have hi2' : i2.val = (current.val + (it.start.val - 1 + 1)) % 128 := by
        rw [Nat.sub_add_cancel hge, ← hi, ← hi1]; exact cast_index hi2 (by omega)
      step as ⟨a1, ha1⟩
      have hstep := h.step i2 hi2'
      rw [Nat.sub_add_cancel hge, ← ha1] at hstep
      split at ho
      · obtain ⟨-, hs', he', hx'⟩ := ho
        refine ⟨he'.trans h1, by simp [hx'], fun _ => ⟨by omega, by omega, ?_⟩, ?_⟩
        · rw [hs', Nat.add_sub_cancel]; exact hstep
        · simp only [hx', hex]; simp; omega
      · obtain ⟨-, hs', he', hx'⟩ := ho
        have : it.start.val = diff.val := by rw [h1] at *; omega
        refine ⟨he'.trans h1, fun _ => this ▸ hstep, by simp [hx'], ?_⟩
        simp only [hx', hex]; simp; omega
  · refine ⟨he, by simp [hx], fun _ => ?_⟩
    simp only [hs]
    exact ⟨by simp, by simp, Cleared.zero _ _⟩

/-- One counter: the answer is the specification's, and the window goes on standing for the
counters taken. It never panics. -/
@[local step]
theorem accept_spec (w : Window) (c : U64) (seen : Finset ℕ) (h : Holds w.last.val w.ring seen) :
    w.accept c ⦃ taken w' =>
      (taken = true ↔ Spec.Fresh limit seen c.val) ∧
      Holds w'.last.val w'.ring (if taken then insert c.val seen else seen) ⦄ := by
  unfold Window.accept
  simp only [BLOCK_BITS, RING_BLOCKS]
  step as ⟨lim, hlim⟩
  split
  · simp only [WP.spec_ok]
    refine ⟨?_, by simpa using h⟩
    simp only [Bool.false_eq_true, false_iff]
    rintro ⟨hlt, -⟩
    scalar_tac
  · step as ⟨block, hb⟩
    split
    · step as ⟨current, hcur⟩
      step as ⟨ahead, hahead⟩
      step as ⟨diff, hdiff⟩
      have hd : diff.val = min (c.val / 64 - w.last.val / 64) 128 := by
        rw [hdiff, ← hb, ← hcur, ← hahead]; simp
      step as ⟨iter, hs, he, hx⟩
      step as ⟨a, ha⟩
      step as ⟨block1, hb1⟩
      step as ⟨i2, hi2⟩
      step as ⟨bit, hbit⟩
      step as ⟨i3, hi3⟩
      have hi3 := cast_index hi3 (by omega)
      step as ⟨old, hold⟩
      step as ⟨i4, hi4⟩
      have hi4 := cast_index hi4 (by omega)
      step as ⟨i5, hi5⟩
      step as ⟨a1, ha1⟩
      step as ⟨i6, hi6⟩
      have hlt : w.last.val < c.val := by scalar_tac
      have hnew : c.val ∉ seen := fun hs => by have := h.newest _ hs; omega
      have hbits := h.advance hlt (after := a) (by rw [← hd, ← hcur]; exact ha)
      obtain ⟨hans, hholds⟩ := mark (fun s hs => (h.newest s hs).trans hlt.le) (.inr (.inr rfl))
        hbits le_rfl (by omega) i4 (by omega) old bit i6 i5
        (by rw [hold, ← getElem!_pos]; congr 1; omega) (by rw [hbit, hi2, one_shl (by omega)]) hi6 hi5
      have hfresh : Spec.Fresh limit seen c.val :=
        ⟨by scalar_tac, hnew, fun s hs => by have := h.newest _ hs; omega⟩
      have : i6 = 0#u64 := hans.mpr hnew
      simp only [this, decide_true, hfresh, ha1, true_and, ite_true]
      exact hholds
    · step as ⟨back, hback⟩
      step as ⟨far, hfar⟩
      split
      · simp only [WP.spec_ok]
        refine ⟨?_, by simpa using h⟩
        simp only [Bool.false_eq_true, false_iff]
        rintro ⟨-, -, hr⟩
        have := (h.reach _).mp hr
        scalar_tac
      · step as ⟨block1, hb1⟩
        step as ⟨i3, hi3⟩
        step as ⟨bit, hbit⟩
        step as ⟨i4, hi4⟩
        have hi4 := cast_index hi4 (by omega)
        step as ⟨old, hold⟩
        step as ⟨i5, hi5⟩
        have hi5 := cast_index hi5 (by omega)
        step as ⟨i6, hi6⟩
        step as ⟨a, ha⟩
        step as ⟨i7, hi7⟩
        have hle : c.val ≤ w.last.val := by scalar_tac
        have hr : w.last.val ≤ c.val + Spec.reach := by scalar_tac
        obtain ⟨hans, hholds⟩ := mark h.newest (h.taken.imp_right .inl) h.bits hle hr i5 (by omega)
          old bit i7 i6
          (by rw [hold, ← getElem!_pos]; congr 1; omega) (by rw [hbit, hi3, one_shl (by omega)]) hi7 hi6
        have hfresh : Spec.Fresh limit seen c.val ↔ c.val ∉ seen :=
          ⟨fun hf => hf.2.1, fun hn => ⟨by scalar_tac, hn, (h.reach _).mpr hr⟩⟩
        subst ha
        by_cases hz : i7 = 0#u64
        · simp only [hz, decide_true, hfresh, hans.mp hz, not_false_eq_true, ite_true, true_and]
          exact hholds
        · have hin : c.val ∈ seen := not_not.mp (mt hans.mpr hz)
          rw [Finset.insert_eq_of_mem hin] at hholds
          simp only [hz, decide_false, hfresh, hin, not_true_eq_false, Bool.false_eq_true,
            ite_false, true_and]
          exact hholds

theorem run_spec (cs : List U64) (w : Window) (seen : Finset ℕ) (h : Holds w.last.val w.ring seen) :
    Spec.wireguard w cs = ok (Spec.answers limit seen (cs.map fun c => (c.val, true))) := by
  induction cs generalizing w seen with
  | nil => rfl
  | cons c cs ih =>
    obtain ⟨⟨taken, w'⟩, hrun, hans, hh⟩ := runs (accept_spec w c seen h)
    have := ih w' _ hh
    simp only [Spec.wireguard, hrun, bind_ok, List.map_cons, Spec.answers]
    cases taken <;> simp_all

theorem correct : Spec.WireGuard := fun cs => by
  unfold Window.Insts.CoreDefaultDefault.default
  simp only [bind_ok]
  exact run_spec cs _ ∅ Holds.empty

end replay
