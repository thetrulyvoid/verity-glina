import { Module, type DynamicModule, type Provider } from "@nestjs/common";
import { APP_FILTER, APP_GUARD, Reflector } from "@nestjs/core";
import { ThrottlerGuard, ThrottlerModule } from "@nestjs/throttler";
import type Database from "better-sqlite3";
import { AdminModule } from "./admin/admin.module.js";
import { ChainModule } from "./chain/chain.module.js";
import { HttpErrorFilter } from "./common/http-exception.filter.js";
import { CoreConfigModule } from "./config/core-config.module.js";
import type { AppOptions } from "./config/tokens.js";
import { HealthModule } from "./health/health.module.js";
import { IncidentModule } from "./incident/incident.module.js";
import { LabReportModule } from "./lab-report/lab-report.module.js";
import { LinaModule } from "./lina/lina.module.js";
import type { Logger } from "./logger.js";
import { RegistryModule } from "./registry/registry.module.js";
import { SealsModule } from "./seals/seals.module.js";
import { SiemModule } from "./siem/siem.module.js";
import { VerifyModule } from "./verify/verify.module.js";
import { WalletModule } from "./wallet/wallet.module.js";

@Module({})
export class AppModule {
  static register(options: AppOptions, db: Database.Database, logger: Logger): DynamicModule {
    return {
      module: AppModule,
      imports: [
        CoreConfigModule.register(options, db, logger),
        ThrottlerModule.forRoot({
          throttlers: [
            {
              ttl: 60_000,
              limit: options.rateLimitMax ?? 60,
            },
          ],
          skipIf: () => options.rateLimit === false,
        }),
        ChainModule,
        SiemModule,
        LinaModule,
        RegistryModule,
        IncidentModule,
        HealthModule,
        VerifyModule,
        SealsModule,
        WalletModule,
        LabReportModule,
        AdminModule,
      ],
      providers: [
        ...throttlerReflectorProvider(),
        { provide: APP_GUARD, useClass: ThrottlerGuard },
        { provide: APP_FILTER, useClass: HttpErrorFilter },
      ],
    };
  }
}

function throttlerReflectorProvider(): Provider[] {
  const params = Reflect.getMetadata("design:paramtypes", ThrottlerGuard) as unknown[] | undefined;
  const token = params?.[2];
  if (typeof token !== "function" || token === Reflector) {
    return [];
  }
  return [{ provide: token, useClass: token as new () => object }];
}
