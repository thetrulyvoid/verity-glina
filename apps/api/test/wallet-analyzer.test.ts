import {
  DEMO_DRAINER_CONTRACT,
  DEMO_GLINA_TOKEN,
  DEMO_GLINA_VAULT,
  DEMO_INVESTOR_WALLET,
  ERC20_AND_NFT_ABI,
  MAX_UINT256,
  decodeWalletInput,
} from "@verity/shared";
import { encodeFunctionData } from "viem";
import { describe, expect, it } from "vitest";
import { buildWalletStateDiff, classifyWalletRisk } from "../src/wallet/wallet-analyzer.js";

describe("wallet-analyzer (pure domain logic)", () => {
  it("classifies bounded approve to official vault as low risk", () => {
    const input = {
      mode: "transaction" as const,
      from: DEMO_INVESTOR_WALLET,
      to: DEMO_GLINA_TOKEN,
      valueWei: "0",
      data: encodeFunctionData({
        abi: ERC20_AND_NFT_ABI,
        functionName: "approve",
        args: [DEMO_GLINA_VAULT, 250_000_000n],
      }),
      chainId: 31337,
    };
    const decoded = decodeWalletInput(input);
    const risk = classifyWalletRisk({
      input,
      decoded,
      targetRecognized: true,
      spenderRecognized: true,
    });
    expect(risk.riskLevel).toBe("low");
  });

  it("classifies unlimited approve to unknown drainer as danger with 100% exposure diff", () => {
    const input = {
      mode: "transaction" as const,
      from: DEMO_INVESTOR_WALLET,
      to: DEMO_GLINA_TOKEN,
      valueWei: "0",
      data: encodeFunctionData({
        abi: ERC20_AND_NFT_ABI,
        functionName: "approve",
        args: [DEMO_DRAINER_CONTRACT, MAX_UINT256],
      }),
      chainId: 31337,
    };
    const decoded = decodeWalletInput(input);
    const risk = classifyWalletRisk({
      input,
      decoded,
      targetRecognized: true,
      spenderRecognized: false,
    });
    const diff = buildWalletStateDiff(input, decoded);
    expect(risk.riskLevel).toBe("danger");
    expect(diff.permissionsBeforeAfter[0]?.unlimited).toBe(true);
  });
});
