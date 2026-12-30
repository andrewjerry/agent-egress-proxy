import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import {
  buildCredentialAad,
  createCredentialInjector,
  createJsonStdoutSink,
  createProxyServer,
  encryptToken,
} from "../dist/index.js";

const keyHex = randomBytes(32).toString("hex");
const demoSecret = ["demo", randomBytes(4).toString("hex")].join("_");

const upstream = createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(
    JSON.stringify({
      path: req.url,
      authInjected: Boolean(req.headers.authorization),
    }),
  );
});

await new Promise((resolve) => upstream.listen(0, "127.0.0.1", resolve));
const upstreamPort = upstream.address().port;

const proxy = createProxyServer({
  policy: {
    allowedDomains: ["api.example.com"],
    denyAll: true,
    allowLocalhost: true,
  },
  credentialInjector: createCredentialInjector(
    [
      {
        service: "demo-upstream",
        domain: "127.0.0.1",
        encryptedToken: encryptToken(demoSecret, keyHex, buildCredentialAad("demo-upstream", "127.0.0.1")),
        tokenType: "Bearer",
      },
    ],
    keyHex,
  ),
  auditSink: createJsonStdoutSink(),
});

await new Promise((resolve) => proxy.listen(0, "127.0.0.1", resolve));
const proxyPort = proxy.address().port;

try {
  const allowedRes = await fetch(
    `http://127.0.0.1:${proxyPort}/_proxy/http://127.0.0.1:${upstreamPort}/v1/hello`,
  );
  console.log("allowed:", allowedRes.status, await allowedRes.json());

  const blockedRes = await fetch(
    `http://127.0.0.1:${proxyPort}/_proxy/http://blocked.example.test/exfil`,
  );
  console.log("blocked:", blockedRes.status, await blockedRes.text());
} finally {
  await new Promise((resolve) => proxy.close(resolve));
  await new Promise((resolve) => upstream.close(resolve));
}
