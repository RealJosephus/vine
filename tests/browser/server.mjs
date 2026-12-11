// Static server for browser e2e tests:
//   - Default routes: cross-origin isolated (COOP/COEP) for pthreads (blink-web.wasm).
//   - /plain/* routes: standard non-isolated page (NO COOP/COEP, crossOriginIsolated === false)
//     for single-threaded cooperative mode (blink-st.wasm).
//   - /license-proxy: same-origin proxy for license servers without CORS headers.
//   - *.gz virtual route for /build/wasm/vine-x86_64-musl.gz: tests gzip DecompressionStream.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".wasm": "application/wasm",
  ".gz": "application/gzip",
};

let cachedGuestGz = null;

export function startServer(port = 0) {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://localhost");
    const isPlain = url.pathname === "/plain" || url.pathname.startsWith("/plain/");
    const relPath = isPlain ? url.pathname.slice("/plain".length) || "/" : url.pathname;
    const headers = isPlain
      ? { "Cache-Control": "no-store" }
      : {
          "Cross-Origin-Opener-Policy": "same-origin",
          "Cross-Origin-Embedder-Policy": "require-corp",
          "Cross-Origin-Resource-Policy": "same-origin",
          "Cache-Control": "no-store",
        };

    if (relPath === "/license-proxy" && req.method === "POST") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const vec = JSON.parse(
        fs.readFileSync(path.join(ROOT, "tests/vectors/axinom-cmaf-h264-singlekey/vector.json"), "utf8")
      );
      const up = await fetch(vec.licenseUrl, {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream", "X-AxDRM-Message": vec.token },
        body: Buffer.concat(chunks),
      });
      res.writeHead(up.status, headers);
      res.end(Buffer.from(await up.arrayBuffer()));
      return;
    }

    if (relPath === "/build/wasm/vine-x86_64-musl.gz") {
      const rawPath = path.join(ROOT, "build/wasm/vine-x86_64-musl");
      if (!fs.existsSync(rawPath)) {
        res.writeHead(404, headers);
        res.end("not found");
        return;
      }
      if (!cachedGuestGz) {
        cachedGuestGz = zlib.gzipSync(fs.readFileSync(rawPath), { level: 1 });
      }
      res.writeHead(200, { ...headers, "Content-Type": "application/gzip" });
      res.end(cachedGuestGz);
      return;
    }

    const file = path.join(ROOT, path.normalize(decodeURIComponent(relPath)));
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
