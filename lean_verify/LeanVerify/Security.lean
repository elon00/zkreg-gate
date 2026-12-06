import LeanVerify.Invariants
namespace LeanVerify
theorem zkreg_gate_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : zkreg_gateMint st amt val = none := by
  simp [zkreg_gateMint, hLock]

theorem zkreg_gate_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * zkreg_gateUnitCostWei) : zkreg_gateMint st amt val = none := by
  unfold zkreg_gateMint
  simp [Nat.not_le_of_lt hUnder]

theorem zkreg_gate_zero_owner_rejected (st : ContractState) :
    zkreg_gateAcceptOwner st 0 = none := by
  simp [zkreg_gateAcceptOwner]
end LeanVerify
