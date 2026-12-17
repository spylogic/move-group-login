// Servidor falso para testes locais: imita o Cloudflare Access (chaves públicas)
// e a API de conteúdo do GitHub, gravando numa pasta temporária. Dados sintéticos.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const port = Number(process.argv[2] || 9999);
const root = process.argv[3];
const jwkPath = process.argv[4];
const pub = JSON.parse(fs.readFileSync(jwkPath, "utf8"));
const log = [];

function sha(buf) { return crypto.createHash("sha1").update(buf).digest("hex"); }

http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  if (u.pathname === "/__log") { res.end(JSON.stringify(log)); return; }
  if (u.pathname === "/cdn-cgi/access/certs") {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ keys: [pub] }));
    return;
  }
  const m = u.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/(.+)$/);
  if (!m) { res.statusCode = 404; res.end("{}"); return; }
  const auth = req.headers.authorization || "";
  log.push({ method: req.method, path: decodeURIComponent(m[2]), auth: auth === "Bearer token-de-teste" });
  if (auth !== "Bearer token-de-teste") { res.statusCode = 401; res.end("{}"); return; }
  const file = path.join(root, decodeURIComponent(m[2]));
  if (req.method === "GET") {
    if (!fs.existsSync(file)) { res.statusCode = 404; res.end("{}"); return; }
    const buf = fs.readFileSync(file);
    if ((req.headers.accept || "").includes("raw")) { res.end(buf); return; }
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ sha: sha(buf), content: buf.length < 1e6 ? buf.toString("base64") : "" }));
    return;
  }
  if (req.method === "PUT") {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString());
      const exists = fs.existsSync(file);
      if (exists && body.sha !== sha(fs.readFileSync(file))) { res.statusCode = 409; res.end("{}"); return; }
      if (!exists && body.sha) { res.statusCode = 422; res.end("{}"); return; }
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, Buffer.from(body.content, "base64"));
      res.statusCode = exists ? 200 : 201;
      res.end("{}");
    });
    return;
  }
  res.statusCode = 405; res.end("{}");
}).listen(port, "127.0.0.1", () => console.log("mock on " + port));
