import LeanVerify.Correctness
namespace LeanVerify
def zkreg_gateInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (zkreg_gateMint zkreg_gateInit 2 (2 * zkreg_gateUnitCostWei)).isSome = true := by decide
example : zkreg_gateMint { zkreg_gateInit with locked := 2 } 1 zkreg_gateUnitCostWei = none := by decide
example : zkreg_gateAcceptOwner zkreg_gateInit 0 = none := by decide
end LeanVerify
