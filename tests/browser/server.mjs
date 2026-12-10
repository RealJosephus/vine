// Static server for the browser e2e: serves the repo root cross-origin isolated (COOP/COEP) so SharedArrayBuffer works.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
};

export function startServer(port = 0) {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const headers = {
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Cache-Control": "no-store",
    };
    if (url.pathname === "/license-proxy" && req.method === "POST") {
      // Optional same-origin proxy so the test can run even where the license server has no CORS.
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const vec = JSON.parse(fs.readFileSync(path.join(ROOT, "tests/vectors/axinom-cmaf-h264-singlekey/vector.json"), "utf8"));
      const up = await fetch(vec.licenseUrl, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-AxDRM-Message": vec.token },
        body: Buffer.concat(chunks),
      });
      res.writeHead(up.status, headers);
      res.end(Buffer.from(await up.arrayBuffer()));
      return;
    }
    const file = path.join(ROOT, path.normalize(decodeURIComponent(url.pathname)));
    if (!file.startsWith(ROOT) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404, headers);
      res.end("not found");
      return;
    }
    res.writeHead(200, { ...headers, "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(port, "127.0.0.1", () => resolve(server)));
}
