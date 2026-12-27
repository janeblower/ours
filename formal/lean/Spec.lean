import Generated.Replay
import Generated.Window

/-! What is proved about the two replay windows. `Generated` is the Rust, translated by Charon and
Aeneas; `Check.lean` states that it meets this file, `Proofs` is why. A person has to read only
this file: Lean checks the rest. -/

open Aeneas Aeneas.Std Result

namespace Spec

/-- How far behind the newest counter one is still taken: 127 blocks of 64. -/
def reach : ℕ := 8128

/-- Whether `c` is to be taken when the counters in `seen` have been: it is below `limit`, new,
and not out of reach of any of them. -/
def Fresh (limit : ℕ) (seen : Finset ℕ) (c : ℕ) : Prop :=
  c < limit ∧ c ∉ seen ∧ ∀ s ∈ seen, s ≤ c + reach

instance (limit : ℕ) (seen : Finset ℕ) (c : ℕ) : Decidable (Fresh limit seen c) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _))

/-- The right answers for a list of counters, one after another. The flag of a counter says whether
it joins `seen` when it is fresh. -/
def answers (limit : ℕ) (seen : Finset ℕ) : List (ℕ × Bool) → List Bool
  | [] => []
  | (c, record) :: cs =>
    decide (Fresh limit seen c) ::
      answers limit (if Fresh limit seen c ∧ record then insert c seen else seen) cs

/-- The answers of the window of WireGuard: `Keypair::accept` calls nothing but `accept`. -/
def wireguard (w : replay.Window) : List U64 → Result (List Bool)
  | [] => ok []
  | c :: cs => do
    let (taken, w) ← w.accept c
    let rest ← wireguard w cs
    ok (taken :: rest)

/-- The answers of the window of Shadowsocks 2022 as `udp.rs` uses it: an id is checked, and one
that is new is added, unless its packet turns out to be bad (the flag is false). -/
def shadowsocks (w : window.Window) : List (U64 × Bool) → Result (List Bool)
  | [] => ok []
  | (id, record) :: ids => do
    let new ← w.check id
    let w ← if new && record then w.add id else ok w
    let rest ← shadowsocks w ids
    ok (new :: rest)

/-- For any counters in any order a new window gives the right answers. An `ok` also means that
nothing on the way panicked, overflowed or indexed outside the ring. The limit is
`RejectAfterMessages` of the WireGuard whitepaper. -/
def WireGuard : Prop := ∀ counters : List U64,
  (do let w ← replay.Window.Insts.CoreDefaultDefault.default; wireguard w counters) =
    ok (answers (2 ^ 64 - 2 ^ 13 - 1) ∅ (counters.map fun c => (c.val, true)))

/-- The same for packet ids, of which 2022 allows every `u64`. -/
def Shadowsocks : Prop := ∀ ids : List (U64 × Bool),
  (do let w ← window.Window.Insts.CoreDefaultDefault.default; shadowsocks w ids) =
    ok (answers (2 ^ 64) ∅ (ids.map fun (id, record) => (id.val, record)))

end Spec
