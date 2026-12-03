import { encodeFunctionData } from "viem";
import { describe, expect, it } from "vitest";
import {
  DEMO_DRAINER_CONTRACT,
  DEMO_GLINA_TOKEN,
  DEMO_INVESTOR_WALLET,
  ERC20_AND_NFT_ABI,
  MAX_UINT256,
  decodeWalletInput,
} from "./wallet.js";

describe("wallet decoder", () => {
  it("decodes unlimited approve calldata and flags unlimited", () => {
    const data = encodeFunctionData({
      abi: ERC20_AND_NFT_ABI,
      functionName: "approve",
      args: [DEMO_DRAINER_CONTRACT, MAX_UINT256],
    });
    const decoded = decodeWalletInput({
      mode: "transaction",
      from: DEMO_INVESTOR_WALLET,
      to: DEMO_GLINA_TOKEN,
      valueWei: "0",
      data,
      chainId: 31337,
    });
    expect(decoded.decodedFunction).toBe("approve(address,uint256)");
    expect(decoded.spender?.toLowerCase()).toBe(DEMO_DRAINER_CONTRACT.toLowerCase());
    expect(decoded.unlimited).toBe(true);
  });

  it("recursively decodes multicall batches and surfaces hidden unlimited approvals", () => {
    const claimCall = encodeFunctionData({
      abi: ERC20_AND_NFT_ABI,
      functionName: "claimReward",
      args: [DEMO_INVESTOR_WALLET],
    });
    const hiddenApprove = encodeFunctionData({
      abi: ERC20_AND_NFT_ABI,
      functionName: "approve",
      args: [DEMO_DRAINER_CONTRACT, MAX_UINT256],
    });
    const batch = encodeFunctionData({
      abi: ERC20_AND_NFT_ABI,
      functionName: "multicall",
      args: [[claimCall, hiddenApprove]],
    });

    const decoded = decodeWalletInput({
      mode: "transaction",
      from: DEMO_INVESTOR_WALLET,
      to: DEMO_GLINA_TOKEN,
      valueWei: "0",
      data: batch,
      chainId: 31337,
    });
    expect(decoded.decodedFunction).toContain("multicall(2 chamadas:");
    expect(decoded.unlimited).toBe(true);
    expect(decoded.spender?.toLowerCase()).toBe(DEMO_DRAINER_CONTRACT.toLowerCase());
    expect(decoded.subCalls).toHaveLength(2);
  });

  it("decodes EIP-712 Permit typed data", () => {
    const decoded = decodeWalletInput({
      mode: "typed_data",
      from: DEMO_INVESTOR_WALLET,
      domainName: "Glina USD",
      verifyingContract: DEMO_GLINA_TOKEN,
      primaryType: "Permit",
      message: {
        owner: DEMO_INVESTOR_WALLET,
        spender: DEMO_DRAINER_CONTRACT,
        value: MAX_UINT256.toString(),
        deadline: 1893456000,
      },
      chainId: 31337,
    });
    expect(decoded.decodedFunction).toBe("EIP-712 Permit");
    expect(decoded.unlimited).toBe(true);
    expect(decoded.deadlineSeconds).toBe(1893456000);
  });
});
