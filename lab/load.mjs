import autocannon from "autocannon";

const target = process.env.LOAD_URL ?? "http://127.0.0.1:3000/health";
const url = new URL(target);

if (url.hostname !== "localhost" && url.hostname !== "127.0.0.1") {
  console.error("Recusado: o teste de carga só pode mirar em localhost.");
  process.exit(1);
}

const result = await autocannon({
  url: target,
  connections: 10,
  duration: 5,
});

console.log(
  JSON.stringify(
    {
      url: target,
      requests: result.requests.average,
      errors: result.errors,
      timeouts: result.timeouts,
      latencyMs: result.latency.average,
    },
    null,
    2,
  ),
);
