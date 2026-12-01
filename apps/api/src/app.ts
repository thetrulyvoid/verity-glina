import { readFileSync } from "node:fs";
import { createHash, timingSafeEqual } from "node:crypto";
import express, { type ErrorRequestHandler, type Express } from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import {
  signedRegistrySchema,
  verifyRequestSchema,
  verifyResponseSchema,
  type SignedRegistry,
} from "@verity/shared";
import { openDatabase } from "./db.js";
import { createLogger, type Logger } from "./logger.js";
import { verifyAgainstRegistry } from "./verify-service.js";

export interface AppOptions {
  databasePath: string;
  sampleRegistryPath: string;
  siteOrigins: string[];
  adminToken?: string;
  rateLimit?: boolean;
  now?: () => Date;
  logger?: Logger;
}

export interface AppHandle {
  app: Express;
  close: () => void;
}

export function createApp(options: AppOptions): AppHandle {
  const logger = options.logger ?? createLogger();
  const db = openDatabase(options.databasePath);
  const loaded = loadSampleRegistry(options.sampleRegistryPath, logger);
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", false);
  app.use(
    helmet({
      // The site runs on another local origin. The allowlist below still limits who can read JSON.
      crossOriginResourcePolicy: { policy: "cross-origin" },
    }),
  );
  app.use(express.json({ limit: "16kb" }));
  if (options.rateLimit !== false) {
    app.use(
      rateLimit({
        windowMs: 60_000,
        limit: 60,
        standardHeaders: true,
        legacyHeaders: false,
        message: { error: "too_many_requests" },
      }),
    );
  }
  app.use((req, res, next) => {
    const origin = req.header("origin");
    if (origin && options.siteOrigins.includes(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");
    }
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });

  app.get("/health", (_req, res) => {
    try {
      db.prepare("SELECT 1 AS ok").get();
      res.status(200).json({ status: "ok", service: "verity-api" });
    } catch {
      logger.log("error", "health_failed");
      res.status(503).json({ status: "unavailable", service: "verity-api" });
    }
  });

  app.post("/verify", (req, res) => {
    const parsed = verifyRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }
    const now = (options.now ?? (() => new Date()))();
    const response = loaded.registry
      ? verifyAgainstRegistry(parsed.data, loaded.registry, now)
      : {
          status: "cannot_confirm" as const,
          reasons: ["O registro de exemplo não pôde ser lido."],
          registryVersion: null,
          validUntil: null,
          checkedAt: now.toISOString(),
          heuristics: [],
        };
    const safe = verifyResponseSchema.parse(response);
    logger.log("info", "verify", { kind: parsed.data.kind, status: safe.status });
    res.status(200).json(safe);
  });

  app.use("/admin", (req, res) => {
    if (!options.adminToken) {
      res.status(503).json({ error: "admin_disabled" });
      return;
    }
    const header = req.header("authorization") ?? "";
    const presented = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
    if (!safeEqual(presented, options.adminToken)) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    logger.log("info", "admin_skeleton", { method: req.method });
    res.status(501).json({ error: "not_implemented" });
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "not_found" });
  });

  const errorHandler: ErrorRequestHandler = (err, _req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const tooLarge =
      typeof err === "object" &&
      err !== null &&
      "type" in err &&
      (err as { type?: string }).type === "entity.too.large";
    if (tooLarge) {
      res.status(413).json({ error: "payload_too_large" });
      return;
    }
    logger.log("error", "unhandled_error", {
      name: err instanceof Error ? err.name : "unknown",
    });
    res.status(500).json({ error: "internal_error" });
  };
  app.use(errorHandler);

  return {
    app,
    close: () => db.close(),
  };
}

function loadSampleRegistry(path: string, logger: Logger): { registry: SignedRegistry | null } {
  try {
    const raw: unknown = JSON.parse(readFileSync(path, "utf8"));
    return { registry: signedRegistrySchema.parse(raw) };
  } catch {
    logger.log("error", "sample_registry_invalid");
    return { registry: null };
  }
}

function safeEqual(left: string, right: string): boolean {
  const leftHash = createHash("sha256").update(left).digest();
  const rightHash = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftHash, rightHash);
}
