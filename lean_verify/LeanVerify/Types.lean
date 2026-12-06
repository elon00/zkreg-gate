-- Grounded in zkreg-gate (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol)
namespace LeanVerify
def zkreg_gateUnitCostWei : Nat := 100000
def zkreg_gateMaxCap : Nat := 10000
def zkreg_gateDecimals : Nat := 18
inductive ZkregGateErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
