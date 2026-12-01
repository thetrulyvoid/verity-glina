import { z } from "zod";

export const heuristicSchema = z.strictObject({
  id: z.string().min(1).max(80),
  severity: z.enum(["info", "warning", "high"]),
  explanation: z.string().min(1).max(400),
});

export const verifyResponseSchema = z.strictObject({
  status: z.enum(["recognized", "not_recognized", "cannot_confirm"]),
  reasons: z.array(z.string().min(1).max(400)).min(1),
  registryVersion: z.number().int().nonnegative().nullable(),
  validUntil: z.iso.datetime().nullable(),
  checkedAt: z.iso.datetime(),
  heuristics: z.array(heuristicSchema),
});

export type Heuristic = z.infer<typeof heuristicSchema>;
export type VerifyResponse = z.infer<typeof verifyResponseSchema>;
export type VerifyStatus = VerifyResponse["status"];
