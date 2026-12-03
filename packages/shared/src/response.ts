import { z } from "zod";

export const heuristicSchema = z.strictObject({
  id: z.string().min(1).max(80),
  severity: z.enum(["info", "warning", "high"]),
  explanation: z.string().min(1).max(400),
});

export const verifyStatusSchema = z.enum(["recognized", "not_recognized", "cannot_confirm"]);

export const extractedEntitySchema = z.strictObject({
  kind: z.enum(["domain", "wallet", "channel", "communique", "handle", "phone"]),
  raw: z.string().min(1).max(500),
  normalized: z.string().min(1).max(500),
  status: verifyStatusSchema,
  note: z.string().min(1).max(300),
});

export const onChainProofSchema = z.strictObject({
  verified: z.boolean(),
  chainId: z.number().int().nonnegative().nullable(),
  contractAddress: z.string().nullable(),
  version: z.number().int().nonnegative().nullable(),
  hashMatchesOnChain: z.boolean().nullable(),
  revokedOnChain: z.boolean().nullable(),
  revokeReason: z.string().nullable().optional(),
  source: z.enum(["onchain", "local_registry"]),
});

export const verifyResponseSchema = z.strictObject({
  status: verifyStatusSchema,
  reasons: z.array(z.string().min(1).max(400)).min(1),
  registryVersion: z.number().int().nonnegative().nullable(),
  validUntil: z.iso.datetime().nullable(),
  checkedAt: z.iso.datetime(),
  heuristics: z.array(heuristicSchema),
  signatureValid: z.boolean().optional(),
  onChainProof: onChainProofSchema.optional(),
  extractedEntities: z.array(extractedEntitySchema).optional(),
  linaExplanation: z.string().min(1).max(800).optional(),
});

export const forensicSignalSchema = z.strictObject({
  id: z.string().min(1).max(80),
  severity: z.enum(["info", "warning", "high"]),
  label: z.string().min(1).max(160),
  detail: z.string().min(1).max(400),
});

export const fileForensicResultSchema = z.strictObject({
  fileType: z.enum(["pdf", "audio", "unknown"]),
  fileName: z.string().min(1).max(260),
  byteLength: z.number().int().nonnegative(),
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  container: z.string().min(1).max(60),
  metadata: z.record(z.string(), z.string()),
  hasEmbeddedScriptsOrActions: z.boolean(),
  hasDigitalSignatureStructure: z.boolean(),
  hasC2paManifest: z.boolean(),
  signals: z.array(forensicSignalSchema),
  summary: z.string().min(1).max(600),
});

export const artifactVerifyResponseSchema = z.strictObject({
  status: verifyStatusSchema,
  sha256: z.string().regex(/^[a-f0-9]{64}$/),
  label: z.string().nullable(),
  reasons: z.array(z.string().min(1).max(400)).min(1),
  registryVersion: z.number().int().nonnegative().nullable(),
  signatureValid: z.boolean(),
  checkedAt: z.iso.datetime(),
  linaExplanation: z.string().min(1).max(800),
});

export const communiqueVerifyResponseSchema = z.strictObject({
  status: verifyStatusSchema,
  code: z.string().min(1).max(40),
  title: z.string().min(1).max(160),
  signatureValid: z.boolean(),
  withinValidity: z.boolean(),
  registryVersion: z.number().int().positive(),
  reasons: z.array(z.string().min(1).max(400)).min(1),
  checkedAt: z.iso.datetime(),
  linaExplanation: z.string().min(1).max(800),
});

export const sessionHandshakeResponseSchema = z.strictObject({
  status: verifyStatusSchema,
  sessionCode: z.string().min(1).max(24),
  advisorId: z.string().nullable(),
  advisorName: z.string().nullable(),
  channel: z.string().nullable(),
  signatureValid: z.boolean(),
  withinValidity: z.boolean(),
  expiresAt: z.iso.datetime().nullable(),
  reasons: z.array(z.string().min(1).max(400)).min(1),
  checkedAt: z.iso.datetime(),
  linaExplanation: z.string().min(1).max(800),
});

export const benchmarkCaseSchema = z.strictObject({
  id: z.string().min(1).max(40),
  label: z.enum(["legítimo", "suspeito"]),
  channel: z.string().min(1).max(40),
  category: z.string().min(1).max(60).optional(),
  text: z.string().min(1).max(2000),
});

export const benchmarkCaseResultSchema = z.strictObject({
  id: z.string(),
  expected: z.enum(["legítimo", "suspeito"]),
  predictedStatus: verifyStatusSchema,
  predictedPositive: z.boolean(),
  correct: z.boolean(),
  channel: z.string(),
  category: z.string(),
  heuristics: z.array(z.string()),
});

export const benchmarkReportSchema = z.strictObject({
  total: z.number().int().nonnegative(),
  truePositives: z.number().int().nonnegative(),
  trueNegatives: z.number().int().nonnegative(),
  falsePositives: z.number().int().nonnegative(),
  falseNegatives: z.number().int().nonnegative(),
  precision: z.number(),
  recall: z.number(),
  f1Score: z.number(),
  falsePositiveRate: z.number(),
  accuracy: z.number(),
  passesGate: z.boolean(),
  checkedAt: z.iso.datetime(),
  cases: z.array(benchmarkCaseResultSchema),
});

export const siemSeveritySchema = z.enum(["info", "warning", "high", "critical"]);

export const siemEventSchema = z.strictObject({
  id: z.string(),
  type: z.enum([
    "rate_limit_exceeded",
    "auth_failed",
    "suspicious_payload",
    "phishing_cluster_detected",
    "invalid_registry_signature",
    "emergency_revoke_triggered",
    "admin_action",
  ]),
  severity: siemSeveritySchema,
  source: z.string(),
  summary: z.string(),
  createdAt: z.iso.datetime(),
});

export const siemAlertSchema = z.strictObject({
  id: z.string(),
  ruleId: z.string(),
  severity: siemSeveritySchema,
  title: z.string(),
  description: z.string(),
  eventCount: z.number().int().positive(),
  status: z.enum(["open", "acknowledged", "resolved"]),
  triggeredAt: z.iso.datetime(),
});

export const incidentStepSchema = z.strictObject({
  id: z.string(),
  window: z.enum(["0-5m", "5-15m", "15-25m", "25-30m"]),
  title: z.string(),
  description: z.string(),
  completed: z.boolean(),
  completedAt: z.iso.datetime().nullable(),
});

export const incidentStateSchema = z.strictObject({
  incidentId: z.string(),
  title: z.string(),
  status: z.enum(["monitoring", "active_response", "contained"]),
  startedAt: z.iso.datetime().nullable(),
  revokedOnChain: z.boolean(),
  revokedVersion: z.number().int().nullable(),
  revokeReason: z.string().nullable(),
  steps: z.array(incidentStepSchema),
});

export type Heuristic = z.infer<typeof heuristicSchema>;
export type VerifyStatus = z.infer<typeof verifyStatusSchema>;
export type ExtractedEntity = z.infer<typeof extractedEntitySchema>;
export type OnChainProof = z.infer<typeof onChainProofSchema>;
export type VerifyResponse = z.infer<typeof verifyResponseSchema>;
export type ForensicSignal = z.infer<typeof forensicSignalSchema>;
export type FileForensicResult = z.infer<typeof fileForensicResultSchema>;
export type ArtifactVerifyResponse = z.infer<typeof artifactVerifyResponseSchema>;
export type CommuniqueVerifyResponse = z.infer<typeof communiqueVerifyResponseSchema>;
export type SessionHandshakeResponse = z.infer<typeof sessionHandshakeResponseSchema>;
export type BenchmarkCase = z.infer<typeof benchmarkCaseSchema>;
export type BenchmarkCaseResult = z.infer<typeof benchmarkCaseResultSchema>;
export type BenchmarkReport = z.infer<typeof benchmarkReportSchema>;
export type SiemSeverity = z.infer<typeof siemSeveritySchema>;
export type SiemEvent = z.infer<typeof siemEventSchema>;
export type SiemAlert = z.infer<typeof siemAlertSchema>;
export type IncidentStep = z.infer<typeof incidentStepSchema>;
export type IncidentState = z.infer<typeof incidentStateSchema>;
