import { describe, expect, it } from "vitest";
import { hashPassword, verifyPassword } from "../src/passwords.js";

describe("passwords", () => {
  it("verifies an argon2id hash and rejects a different password", async () => {
    const hash = await hashPassword("frase-ficticia-de-teste");
    expect(hash.startsWith("$argon2id$")).toBe(true);
    expect(await verifyPassword(hash, "frase-ficticia-de-teste")).toBe(true);
    expect(await verifyPassword(hash, "outra-frase")).toBe(false);
  });
});
