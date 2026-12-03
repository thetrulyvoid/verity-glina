import { describe, expect, it } from "vitest";
import { runLabSuite } from "./verify-lab.mjs";

describe("Security Lab Red vs Blue", () => {
  it("reproduces the 11 lab flaws and blocks them on hardened-app", async () => {
    const report = await runLabSuite({ writeReports: false });
    expect(report.findings).toHaveLength(11);
    expect(report.chainPublish).toBeNull();
    expect(report.mode).toBe("local_ephemeral_127.0.0.1_without_evm");
    expect(report.publishScope).toContain("lab/chain-suite.mjs");
    expect(report.publishScope).toContain("não prova publicação on-chain");
    expect(report.revision.baseCommit).toMatch(/^[0-9a-f]{40}$|^desconhecida$/);
    expect(report.revision.examinedFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(report.revision.examinedFiles).toContain("lab/verify-lab.mjs");

    for (const finding of report.findings) {
      expect(finding.vulnerableResult.exploited, `${finding.id} should be exploitable`).toBe(true);
      expect(finding.hardenedResult.blocked, `${finding.id} should be blocked`).toBe(true);
      expect(finding.probe, `${finding.id} probe`).toMatch(/^probe/);
      expect(finding.testRef, `${finding.id} testRef`).toBe(`lab/verify-lab.mjs ${finding.probe}`);
      expect(finding.cause.length, `${finding.id} cause`).toBeGreaterThan(finding.title.length);
      expect(finding.reproduction, `${finding.id} reproduction`).toMatch(/POST |GET /);
    }

    expect(report.loadTest.errors).toBe(0);
    expect(report.loadTest.timeouts).toBe(0);
    expect(report.loadTest.status4xxRateLimited).toBeGreaterThan(0);
    expect(report.siemEventsCapturedOnHardened).toBeGreaterThan(0);
  });
});
