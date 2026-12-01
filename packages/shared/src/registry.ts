import { isAddress } from "viem";
import { z } from "zod";

export const registryEntrySchema = z
  .strictObject({
    type: z.enum(["domain", "wallet", "channel"]),
    value: z.string().trim().min(1).max(500),
    label: z.string().trim().min(1).max(120),
    status: z.enum(["active", "revoked"]),
  })
  .superRefine((entry, ctx) => {
    if (entry.type === "wallet" && !isAddress(entry.value)) {
      ctx.addIssue({ code: "custom", message: "invalid_wallet", path: ["value"] });
    }
    if (entry.type === "domain") {
      const domain = entry.value.toLowerCase();
      const shapeOk =
        /^[a-z0-9.-]+$/.test(domain) && domain.includes(".") && !domain.includes("..");
      if (!shapeOk) {
        ctx.addIssue({ code: "custom", message: "invalid_domain", path: ["value"] });
      }
    }
    if (entry.type === "channel") {
      try {
        const url = new URL(entry.value);
        if (url.protocol !== "https:" || !url.hostname.endsWith(".example")) {
          throw new Error("invalid_channel");
        }
      } catch {
        ctx.addIssue({ code: "custom", message: "invalid_channel", path: ["value"] });
      }
    }
  });

export const signedRegistrySchema = z
  .strictObject({
    version: z.number().int().positive(),
    issuedAt: z.iso.datetime(),
    validUntil: z.iso.datetime(),
    entries: z.array(registryEntrySchema).min(1),
    signer: z.string().refine((value) => isAddress(value), { message: "invalid_signer" }),
    signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/),
  })
  .superRefine((registry, ctx) => {
    if (Date.parse(registry.validUntil) <= Date.parse(registry.issuedAt)) {
      ctx.addIssue({
        code: "custom",
        message: "validity_out_of_order",
        path: ["validUntil"],
      });
    }
  });

export const verifyRequestSchema = z.strictObject({
  kind: z.enum(["domain", "wallet", "channel", "message"]),
  value: z.string().trim().min(1).max(500),
});

export type RegistryEntry = z.infer<typeof registryEntrySchema>;
export type SignedRegistry = z.infer<typeof signedRegistrySchema>;
export type VerifyRequest = z.infer<typeof verifyRequestSchema>;
