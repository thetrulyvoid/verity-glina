import { describe, expect, it } from "vitest";
import { waitUntilDown } from "./local-node.mjs";
import { runChainPublishSuite } from "./chain-suite.mjs";

describe("lab RegistroOficial on local node", () => {
  it(
    "publishes only through the local contract and stops the node",
    async () => {
      const report = await runChainPublishSuite();
      expect(report.chainId).toBe(31337);
      expect(report.contractAddress).toMatch(/^0x[0-9a-fA-F]{40}$/);
      expect(report.ok).toBe(true);
      expect(report.nodeStopped).toBe(true);
      expect(report.cases.map((item) => item.id)).toEqual([
        "C01",
        "C02",
        "C03",
        "C04",
        "C05",
        "C06",
        "C07",
        "C08",
      ]);
      for (const item of report.cases) {
        expect(item.pass, item.id).toBe(true);
      }
    },
    120_000,
  );

  it(
    "stops the node and the lab processes when the suite throws",
    async () => {
      let rpcUrl = "";
      await expect(
        runChainPublishSuite({
          crash: true,
          rememberRpc(url) {
            rpcUrl = url;
          },
        }),
      ).rejects.toThrow("falha-proposital");
      expect(rpcUrl.startsWith("http://127.0.0.1:")).toBe(true);
      expect(await waitUntilDown(rpcUrl)).toBe(true);
    },
    120_000,
  );
});
