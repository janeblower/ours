import Proofs.Replay
import Proofs.Window

/-! The theorems, and every axiom each one rests on: these three are Lean's own. A `sorry`, a
`native_decide` or an axiom in the translation would show here and fail the build. -/

theorem wireguard : Spec.WireGuard := replay.correct

theorem shadowsocks : Spec.Shadowsocks := window.correct

/-- info: 'wireguard' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms wireguard

/-- info: 'shadowsocks' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms shadowsocks
