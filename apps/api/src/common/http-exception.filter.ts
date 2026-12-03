import {
  Catch,
  HttpException,
  HttpStatus,
  Inject,
  type ArgumentsHost,
  type ExceptionFilter,
} from "@nestjs/common";
import { ThrottlerException } from "@nestjs/throttler";
import type { Request, Response } from "express";
import { APP_LOGGER } from "../config/tokens.js";
import type { Logger } from "../logger.js";
import { SiemService } from "../siem/siem.service.js";

@Catch()
export class HttpErrorFilter implements ExceptionFilter {
  constructor(
    @Inject(APP_LOGGER) private readonly logger: Logger,
    @Inject(SiemService) private readonly siem: SiemService,
  ) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const res = ctx.getResponse<Response>();
    const req = ctx.getRequest<Request>();

    if (res.headersSent) {
      return;
    }

    const tooLarge =
      typeof exception === "object" &&
      exception !== null &&
      "type" in exception &&
      (exception as { type?: string }).type === "entity.too.large";

    if (tooLarge) {
      this.siem.recordEvent({
        type: "suspicious_payload",
        severity: "warning",
        source: req.path,
        summary: "Corpo de requisição excedeu o limite seguro de 16kb (HTTP 413).",
      });
      res.status(HttpStatus.PAYLOAD_TOO_LARGE).json({ error: "payload_too_large" });
      return;
    }

    if (exception instanceof ThrottlerException) {
      this.siem.recordEvent({
        type: "rate_limit_exceeded",
        severity: "warning",
        source: req.path,
        summary: "Limite de requisições excedido (HTTP 429).",
      });
      res.status(HttpStatus.TOO_MANY_REQUESTS).json({ error: "too_many_requests" });
      return;
    }

    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const body = exception.getResponse();

      if (status === HttpStatus.NOT_FOUND) {
        res.status(status).json({ error: "not_found" });
        return;
      }

      if (typeof body === "object" && body !== null && "error" in body) {
        res.status(status).json(body);
        return;
      }

      res.status(status).json({ error: "request_error" });
      return;
    }

    this.logger.log("error", "unhandled_error", {
      name: exception instanceof Error ? exception.name : "unknown",
    });
    res.status(HttpStatus.INTERNAL_SERVER_ERROR).json({ error: "internal_error" });
  }
}
