import { spawn } from "node:child_process";
import net from "node:net";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "..");
const HARDHAT_BIN = resolve(ROOT, "node_modules/.bin/hardhat");
const CONTRACTS_DIR = resolve(ROOT, "contracts");

export function freePort() {
  return new Promise((resolvePort, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close((error) => {
        if (error) reject(error);
        else resolvePort(port);
      });
    });
    server.on("error", reject);
  });
}

export async function stopChild(child) {
  if (!child?.pid) return;
  try {
    process.kill(-child.pid, "SIGTERM");
  } catch {
    try {
      child.kill("SIGTERM");
    } catch {
      // already gone
    }
  }
  const exited = await Promise.race([
    new Promise((resolveExit) => {
      child.once("exit", () => resolveExit(true));
    }),
    new Promise((resolveExit) => {
      setTimeout(() => resolveExit(false), 1_500);
    }),
  ]);
  if (!exited) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      try {
        child.kill("SIGKILL");
      } catch {
        // already gone
      }
    }
  }
}

async function waitForLocalChain(rpcUrl, timeoutMs) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
        signal: AbortSignal.timeout(800),
      });
      if (response.ok) {
        const body = await response.json();
        if (body.result === "0x7a69") return;
      }
    } catch {
      // node still booting
    }
    await new Promise((resolveWait) => setTimeout(resolveWait, 300));
  }
  throw new Error("local_node_timeout");
}

export async function waitUntilDown(rpcUrl, timeoutMs = 3_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (!(await rpcAccepts(rpcUrl))) return true;
    await new Promise((resolveWait) => setTimeout(resolveWait, 200));
  }
  return !(await rpcAccepts(rpcUrl));
}

export async function rpcAccepts(rpcUrl) {
  try {
    const response = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      signal: AbortSignal.timeout(800),
    });
    return response.ok;
  } catch {
    return false;
  }
}

export async function startLocalNode() {
  const port = await freePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const child = spawn(HARDHAT_BIN, ["node", "--hostname", "127.0.0.1", "--port", String(port)], {
    cwd: CONTRACTS_DIR,
    detached: true,
    stdio: "ignore",
  });
  try {
    await waitForLocalChain(rpcUrl, 90_000);
  } catch (error) {
    await stopChild(child);
    throw error;
  }
  return {
    rpcUrl,
    port,
    close: () => stopChild(child),
  };
}
