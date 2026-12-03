import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { extname, join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { createApp, type AppHandle } from "../../api/dist/app.js";

const DIST_DIR = resolve(import.meta.dirname, "../dist");
const CHROME_BIN = ["google-chrome", "chromium", "chromium-browser"].find((bin) =>
  ["/usr/bin", "/usr/local/bin"].some((dir) => existsSync(join(dir, bin))),
);

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

function startStaticSiteServer(): Promise<{ server: Server; url: string; origin: string }> {
  return new Promise((resolvePromise) => {
    const server = createServer((req, res) => {
      const reqPath = (req.url ?? "/").split("?")[0] ?? "/";
      const normalized = reqPath === "/" ? "/index.html" : reqPath;
      const candidates = [join(DIST_DIR, normalized), join(DIST_DIR, normalized, "index.html")];
      const filePath = candidates.find((p) => existsSync(p) && !p.endsWith("/"));
      if (!filePath || !filePath.startsWith(DIST_DIR)) {
        res.writeHead(404);
        res.end("Not found");
        return;
      }
      const mime = MIME_TYPES[extname(filePath)] ?? "application/octet-stream";
      res.writeHead(200, { "content-type": mime });
      res.end(readFileSync(filePath));
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      const origin = `http://127.0.0.1:${addr.port}`;
      resolvePromise({ server, url: origin, origin });
    });
  });
}

class CdpClient {
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();
  private readonly eventListeners = new Map<string, Array<(params: unknown) => void>>();

  private constructor(private readonly ws: WebSocket) {
    ws.addEventListener("message", (event) => {
      const msg = JSON.parse(String(event.data)) as {
        id?: number;
        method?: string;
        params?: unknown;
        result?: unknown;
        error?: { message?: string };
      };
      if (typeof msg.id === "number") {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(msg.error.message ?? "cdp_error"));
        } else {
          entry.resolve(msg.result);
        }
        return;
      }
      if (msg.method) {
        for (const handler of this.eventListeners.get(msg.method) ?? []) {
          handler(msg.params);
        }
      }
    });
  }

  static async connect(wsUrl: string): Promise<CdpClient> {
    const ws = new WebSocket(wsUrl);
    await new Promise<void>((resolvePromise, rejectPromise) => {
      ws.addEventListener("open", () => resolvePromise(), { once: true });
      ws.addEventListener("error", () => rejectPromise(new Error("cdp_connect_failed")), {
        once: true,
      });
    });
    return new CdpClient(ws);
  }

  on(method: string, handler: (params: unknown) => void): void {
    const list = this.eventListeners.get(method) ?? [];
    list.push(handler);
    this.eventListeners.set(method, list);
  }

  send<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const id = this.nextId++;
    return new Promise<T>((resolvePromise, rejectPromise) => {
      this.pending.set(id, {
        resolve: (value) => resolvePromise(value as T),
        reject: rejectPromise,
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate<T = unknown>(expression: string): Promise<T> {
    const res = await this.send<{
      result?: { value?: T };
      exceptionDetails?: { text?: string };
    }>("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.text ?? "runtime_eval_error");
    }
    return res.result?.value as T;
  }

  async waitFor<T>(fnExpr: string, timeoutMs = 6000): Promise<T> {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const value = await this.evaluate<T>(fnExpr);
      if (value) return value;
      await new Promise((r) => setTimeout(r, 80));
    }
    throw new Error(`Timeout waiting for: ${fnExpr}`);
  }

  close(): void {
    this.ws.close();
  }
}

async function launchChromePage(portTargetUrl: string): Promise<{
  chrome: ChildProcess;
  client: CdpClient;
}> {
  const chrome = spawn(
    CHROME_BIN ?? "google-chrome",
    [
      "--headless",
      "--no-sandbox",
      "--disable-gpu",
      "--remote-debugging-port=0",
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  const browserWs = await new Promise<string>((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => rejectPromise(new Error("chrome_launch_timeout")), 8000);
    chrome.stderr?.on("data", (chunk) => {
      const match = String(chunk).match(/DevTools listening on (ws:\/\/\S+)/);
      if (match?.[1]) {
        clearTimeout(timer);
        resolvePromise(match[1]);
      }
    });
  });

  const baseHttp = browserWs.replace(/^ws:/, "http:").replace(/\/devtools\/browser\/.*$/, "");
  const pagesRes = await fetch(`${baseHttp}/json/list`);
  const pages = (await pagesRes.json()) as Array<{ webSocketDebuggerUrl?: string; url: string }>;
  const pageWs = pages.find((p) => p.webSocketDebuggerUrl)?.webSocketDebuggerUrl;
  if (!pageWs) {
    chrome.kill("SIGTERM");
    throw new Error("chrome_no_page_target");
  }

  const client = await CdpClient.connect(pageWs);
  await client.send("Page.enable");
  await client.send("Runtime.enable");
  await client.send("Fetch.enable", {
    patterns: [{ urlPattern: "http://127.0.0.1:3000/*" }],
  });
  client.on("Fetch.requestPaused", (rawParams) => {
    const p = rawParams as {
      requestId: string;
      request: {
        url: string;
        method: string;
        headers: Record<string, string>;
        postData?: string;
      };
    };
    const rewritten = p.request.url.replace("http://127.0.0.1:3000", portTargetUrl);
    void (async () => {
      try {
        const res = await fetch(rewritten, {
          method: p.request.method,
          headers: p.request.headers,
          ...(p.request.postData ? { body: p.request.postData } : {}),
        });
        const buf = Buffer.from(await res.arrayBuffer());
        const responseHeaders = Array.from(res.headers.entries()).map(([name, value]) => ({
          name,
          value,
        }));
        await client.send("Fetch.fulfillRequest", {
          requestId: p.requestId,
          responseCode: res.status,
          responseHeaders,
          ...(buf.length > 0 ? { body: buf.toString("base64") } : {}),
        });
      } catch {
        await client.send("Fetch.failRequest", {
          requestId: p.requestId,
          errorReason: "Failed",
        });
      }
    })();
  });

  return { chrome, client };
}

describe("@verity/site build & homepage flow E2E", () => {
  let apiHandle: AppHandle | null = null;
  let apiServer: Server | null = null;
  let siteServer: Server | null = null;
  let chromeProc: ChildProcess | null = null;
  let cdpClient: CdpClient | null = null;

  afterAll(async () => {
    cdpClient?.close();
    chromeProc?.kill("SIGTERM");
    if (siteServer) await new Promise<void>((r) => siteServer?.close(() => r()));
    if (apiServer) await new Promise<void>((r) => apiServer?.close(() => r()));
    if (apiHandle) await apiHandle.close();
  });

  it("renders all 5 built routes with real interactive controls", () => {
    const routes = [
      "index.html",
      "carteira/index.html",
      "incidente/index.html",
      "laboratorio/index.html",
      "protocolo/index.html",
    ];
    for (const route of routes) {
      const html = readFileSync(join(DIST_DIR, route), "utf8");
      expect(html.length).toBeGreaterThan(500);
    }
    const home = readFileSync(join(DIST_DIR, "index.html"), "utf8");
    expect(home).toContain('id="verify-form"');
    expect(home).toContain('id="panel-forensics"');
    expect(home).toContain('id="panel-handshake"');
    expect(home).toContain('id="panel-communiques"');
  });

  it.skipIf(!CHROME_BIN)(
    "runs the full homepage verification and forensic flow in headless Chrome against NestJS API",
    async () => {
      const site = await startStaticSiteServer();
      siteServer = site.server;

      apiHandle = await createApp({
        databasePath: ":memory:",
        sampleRegistryPath: resolve(import.meta.dirname, "../../api/data/sample-registry.json"),
        benchmarkDatasetPath: resolve(import.meta.dirname, "../../../docs/mensagens-sinteticas.json"),
        siteOrigins: [site.origin],
        rateLimit: false,
        now: () => new Date("2026-06-01T00:00:00.000Z"),
      });

      const server = apiHandle.app.listen(0, "127.0.0.1");
      apiServer = server;
      await new Promise<void>((resolvePromise) => server.once("listening", resolvePromise));
      const apiAddr = server.address() as { port: number };
      const apiUrl = `http://127.0.0.1:${apiAddr.port}`;

      const launched = await launchChromePage(apiUrl);
      chromeProc = launched.chrome;
      cdpClient = launched.client;

      await cdpClient.send("Page.navigate", { url: `${site.url}/` });
      await cdpClient.waitFor<boolean>(
        'document.documentElement.dataset.verityReady === "true" && Boolean(document.querySelector("#verify-form"))',
      );

      // Flow 1: Official domain -> recognized
      await cdpClient.evaluate(`(() => {
        const kind = document.querySelector("#kind");
        const value = document.querySelector("#value");
        const form = document.querySelector("#verify-form");
        kind.value = "domain";
        value.value = "glina.example";
        form.requestSubmit();
      })()`);

      const recognizedText = await cdpClient.waitFor<string | false>(`(() => {
        const res = document.querySelector("#result");
        return res && !res.hidden && res.dataset.status === "recognized" ? res.textContent : false;
      })()`);
      expect(recognizedText).toContain("Reconhecido no registro oficial");

      const linaOk = await cdpClient.evaluate<string>(
        'document.querySelector("#lina-text")?.textContent ?? ""',
      );
      expect(linaOk).toContain("registro oficial");

      // Flow 2: Lookalike phishing domain -> not_recognized + anti-phishing Lina warning
      await cdpClient.evaluate(`(() => {
        const kind = document.querySelector("#kind");
        const value = document.querySelector("#value");
        const form = document.querySelector("#verify-form");
        kind.value = "domain";
        value.value = "gl1na.example";
        form.requestSubmit();
      })()`);

      const phishingText = await cdpClient.waitFor<string | false>(`(() => {
        const res = document.querySelector("#result");
        return res && !res.hidden && res.dataset.status === "not_recognized" ? res.textContent : false;
      })()`);
      expect(phishingText).toContain("Não reconhecido");

      const linaWarn = await cdpClient.evaluate<string>(
        'document.querySelector("#lina-text")?.textContent ?? ""',
      );
      expect(linaWarn).toContain("imitação");

      // Flow 3: Client-side forensics tab -> risky PDF sample
      await cdpClient.evaluate(`(() => {
        document.querySelector("#tab-forensics")?.click();
        document.querySelector("#sample-pdf-risky")?.click();
      })()`);

      const forensicText = await cdpClient.waitFor<string | false>(`(() => {
        const out = document.querySelector("#forensic-output");
        return out && !out.hidden && out.dataset.status !== "pending" ? out.textContent : false;
      })()`);
      expect(forensicText).toContain("/JS");
    },
    20_000,
  );
});
