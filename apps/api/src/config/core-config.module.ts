import { Global, Module, type DynamicModule } from "@nestjs/common";
import type Database from "better-sqlite3";
import type { Logger } from "../logger.js";
import { APP_LOGGER, APP_OPTIONS, DATABASE_CONN, type AppOptions } from "./tokens.js";

@Global()
@Module({})
export class CoreConfigModule {
  static register(options: AppOptions, db: Database.Database, logger: Logger): DynamicModule {
    return {
      module: CoreConfigModule,
      providers: [
        { provide: APP_OPTIONS, useValue: options },
        { provide: DATABASE_CONN, useValue: db },
        { provide: APP_LOGGER, useValue: logger },
      ],
      exports: [APP_OPTIONS, DATABASE_CONN, APP_LOGGER],
    };
  }
}
