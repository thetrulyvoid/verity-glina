import "reflect-metadata";
import type { INestApplication } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { DocumentBuilder, SwaggerModule } from "@nestjs/swagger";
import express, { type Express, type Request, type Response, type NextFunction } from "express";
import helmet from "helmet";
import { AppModule } from "./app.module.js";
import { HttpErrorFilter } from "./common/http-exception.filter.js";
import type { AppOptions } from "./config/tokens.js";
import { openDatabase } from "./db.js";
import { createLogger } from "./logger.js";
import { SiemService } from "./siem/siem.service.js";

export type { AppOptions } from "./config/tokens.js";

export interface AppHandle {
  app: Express;
  nestApp: INestApplication;
  close: () => Promise<void>;
}

export async function createApp(options: AppOptions): Promise<AppHandle> {
  const logger = options.logger ?? createLogger();
  const db = openDatabase(options.databasePath);

  const nestApp = await NestFactory.create(AppModule.register(options, db, logger), {
    logger: false,
    bodyParser: false,
    abortOnError: false,
  });

  const expressApp = nestApp.getHttpAdapter().getInstance() as Express;
  expressApp.disable("x-powered-by");
  expressApp.set("trust proxy", false);

  expressApp.use(
    helmet({
      // The site runs on another local origin. The allowlist below still limits who can read JSON.
      crossOriginResourcePolicy: { policy: "cross-origin" },
    }),
  );

  expressApp.use(express.json({ limit: "16kb" }));

  expressApp.use((req: Request, res: Response, next: NextFunction) => {
    const origin = req.header("origin");
    if (origin && options.siteOrigins.includes(origin)) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
    }
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });

  const siem = nestApp.get(SiemService);
  nestApp.useGlobalFilters(new HttpErrorFilter(logger, siem));

  if (process.env.NODE_ENV !== "production") {
    const swaggerConfig = new DocumentBuilder()
      .setTitle("Verity Glina API")
      .setDescription("API Modular Anti-Golpe, Selos EIP-712, Firewall Web3 e Mini-SIEM (Fictício)")
      .setVersion("0.2.0")
      .addBearerAuth()
      .build();
    const document = SwaggerModule.createDocument(nestApp, swaggerConfig);
    SwaggerModule.setup("docs", nestApp, document);
  }

  await nestApp.init();

  return {
    app: expressApp,
    nestApp,
    close: async () => {
      await nestApp.close();
      db.close();
    },
  };
}
