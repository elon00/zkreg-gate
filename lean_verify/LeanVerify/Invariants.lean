import LeanVerify.Transitions
namespace LeanVerify
def zkreg_gateSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= zkreg_gateMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
