import { describe, expect, it } from "vitest";
import { runLabSuite } from "./verify-lab.mjs";

describe("Security Lab Red vs Blue", () => {
  it("reproduces all 6 vulnerabilities on vulnerable-app and blocks 100% on hardened-app", async () => {
    const report = await runLabSuite({ writeReports: false });
    expect(report.findings).toHaveLength(6);

    for (const finding of report.findings) {
      expect(finding.vulnerableResult.exploited, `${finding.id} should be exploitable`).toBe(true);
      expect(finding.hardenedResult.blocked, `${finding.id} should be blocked`).toBe(true);
    }

    expect(report.loadTest.errors).toBe(0);
    expect(report.loadTest.timeouts).toBe(0);
    expect(report.loadTest.status4xxRateLimited).toBeGreaterThan(0);
    expect(report.siemEventsCapturedOnHardened).toBeGreaterThan(0);
  });
});
