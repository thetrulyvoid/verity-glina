import { isAddress } from "viem";
import { z } from "zod";

export const registryEntryTypeSchema = z.enum([
  "domain",
  "wallet",
  "channel",
  "communique",
  "artifact_hash",
  "advisor",
]);

export const registryEntrySchema = z
  .strictObject({
    type: registryEntryTypeSchema,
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
    if (entry.type === "artifact_hash") {
      const normalized = entry.value.toLowerCase().replace(/^0x/, "");
      if (!/^[a-f0-9]{64}$/.test(normalized)) {
        ctx.addIssue({ code: "custom", message: "invalid_artifact_hash", path: ["value"] });
      }
    }
    if (entry.type === "communique") {
      if (!/^[A-Z0-9-]{4,40}$/i.test(entry.value)) {
        ctx.addIssue({ code: "custom", message: "invalid_communique_code", path: ["value"] });
      }
    }
    if (entry.type === "advisor") {
      if (entry.value.length < 3 || entry.value.length > 120) {
        ctx.addIssue({ code: "custom", message: "invalid_advisor", path: ["value"] });
      }
    }
  });

export const registryPayloadSchema = z
  .strictObject({
    version: z.number().int().positive(),
    issuedAt: z.iso.datetime(),
    validUntil: z.iso.datetime(),
    entries: z.array(registryEntrySchema).min(1),
    signer: z.string().refine((value) => isAddress(value), { message: "invalid_signer" }),
  })
  .superRefine(refineValidity);

export const signedRegistrySchema = registryPayloadSchema.extend({
  signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/),
});

export const verifyRequestSchema = z.strictObject({
  kind: z.enum(["domain", "wallet", "channel", "message", "communique", "artifact_hash"]),
  value: z.string().trim().min(1).max(2000),
});

interface IssueContext {
  addIssue(issue: { code: "custom"; message: string; path: (string | number)[] }): void;
}

function refineValidity(
  registry: { issuedAt: string; validUntil: string },
  ctx: IssueContext,
): void {
  if (!isWholeSeconds(registry.issuedAt)) {
    ctx.addIssue({ code: "custom", message: "issued_at_subsecond", path: ["issuedAt"] });
  }
  if (!isWholeSeconds(registry.validUntil)) {
    ctx.addIssue({ code: "custom", message: "valid_until_subsecond", path: ["validUntil"] });
  }
  if (Date.parse(registry.validUntil) <= Date.parse(registry.issuedAt)) {
    ctx.addIssue({
      code: "custom",
      message: "validity_out_of_order",
      path: ["validUntil"],
    });
  }
}

function isWholeSeconds(iso: string): boolean {
  const millis = Date.parse(iso);
  return Number.isFinite(millis) && millis % 1000 === 0;
}

export function readRegistryPayload(value: unknown): RegistryPayload {
  if (typeof value === "object" && value !== null && "signature" in value) {
    const { signature: _signature, ...payload } = signedRegistrySchema.parse(value);
    return payload;
  }
  return registryPayloadSchema.parse(value);
}

export const signedCommuniqueSchema = z
  .strictObject({
    id: z.string().trim().min(1).max(64),
    code: z.string().trim().regex(/^[A-Z0-9-]{4,40}$/i),
    title: z.string().trim().min(1).max(160),
    body: z.string().trim().min(1).max(2000),
    issuedAt: z.iso.datetime(),
    validUntil: z.iso.datetime(),
    registryVersion: z.number().int().positive(),
    signer: z.string().refine((value) => isAddress(value), { message: "invalid_signer" }),
    signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/),
  })
  .superRefine((doc, ctx) => {
    if (Date.parse(doc.validUntil) <= Date.parse(doc.issuedAt)) {
      ctx.addIssue({ code: "custom", message: "validity_out_of_order", path: ["validUntil"] });
    }
  });

export const sessionHandshakeChallengeRequestSchema = z.strictObject({
  advisorId: z.string().trim().min(3).max(80),
  channel: z.enum(["voice_call", "whatsapp", "video_call", "in_person"]).default("voice_call"),
});

export const signedSessionHandshakeSchema = z
  .strictObject({
    sessionCode: z.string().trim().regex(/^[A-Z0-9-]{6,24}$/),
    advisorId: z.string().trim().min(3).max(80),
    advisorName: z.string().trim().min(2).max(120),
    channel: z.enum(["voice_call", "whatsapp", "video_call", "in_person"]),
    issuedAt: z.iso.datetime(),
    expiresAt: z.iso.datetime(),
    nonce: z.string().trim().regex(/^0x[a-fA-F0-9]{16,64}$/),
    signer: z.string().refine((value) => isAddress(value), { message: "invalid_signer" }),
    signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/),
  })
  .superRefine((claim, ctx) => {
    if (Date.parse(claim.expiresAt) <= Date.parse(claim.issuedAt)) {
      ctx.addIssue({ code: "custom", message: "validity_out_of_order", path: ["expiresAt"] });
    }
  });

export const sessionHandshakeVerifyRequestSchema = z.strictObject({
  sessionCode: z.string().trim().min(4).max(24),
  claim: signedSessionHandshakeSchema.optional(),
});

export const artifactHashVerifyRequestSchema = z.strictObject({
  sha256: z.string().trim().regex(/^(0x)?[a-fA-F0-9]{64}$/),
  fileType: z.enum(["pdf", "audio", "other"]).default("pdf"),
  clientFlags: z.array(z.string().trim().min(1).max(80)).max(20).optional(),
});

export type RegistryEntryType = z.infer<typeof registryEntryTypeSchema>;
export type RegistryEntry = z.infer<typeof registryEntrySchema>;
export type RegistryPayload = z.infer<typeof registryPayloadSchema>;
export type SignedRegistry = z.infer<typeof signedRegistrySchema>;
export type VerifyRequest = z.infer<typeof verifyRequestSchema>;
export type SignedCommunique = z.infer<typeof signedCommuniqueSchema>;
export type SessionHandshakeChallengeRequest = z.infer<typeof sessionHandshakeChallengeRequestSchema>;
export type SignedSessionHandshake = z.infer<typeof signedSessionHandshakeSchema>;
export type SessionHandshakeVerifyRequest = z.infer<typeof sessionHandshakeVerifyRequestSchema>;
export type ArtifactHashVerifyRequest = z.infer<typeof artifactHashVerifyRequestSchema>;
