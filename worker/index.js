// Move Group — Worker que entrega o site e os dados.
//
// O site inteiro (index.html, admin.html) e estas rotas /api/* ficam atrás do
// Cloudflare Access: só chega aqui quem fez login com um e-mail autorizado.
// Mesmo assim, toda rota /api/* confere de novo o token assinado que o Access
// manda (cabeçalho Cf-Access-Jwt-Assertion), para não depender só da
// configuração do painel.
//
// Os dados continuam no repositório PRIVADO spylogic/move-group-data, lido e
// gravado pela API do GitHub com um token que só existe aqui (secret
// GITHUB_TOKEN). Nada de dados de beneficiários fica público.
//
// Variáveis (wrangler.jsonc / painel):
//   ACCESS_TEAM_DOMAIN  ex.: https://minha-equipe.cloudflareaccess.com
//   ACCESS_AUD          "Application Audience (AUD) Tag" da aplicação no Access
//   ADMIN_EMAILS        e-mails que podem abrir a Gestão, separados por vírgula
//   DATA_REPO           ex.: spylogic/move-group-data
//   DATA_BRANCH         ex.: main
//   GITHUB_API          opcional, só para testes (padrão https://api.github.com)
// Secret:
//   GITHUB_TOKEN        token fine-grained com Contents: Read and write só no DATA_REPO

const MAX_UPLOAD_BYTES = 60 * 1024 * 1024;
const KINDS = new Set(["atual", "futura", "inadimplentes"]);

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      // Arquivos do site: entregues pelo próprio Cloudflare (assets).
      return env.ASSETS.fetch(request);
    }

    let identity;
    try {
      identity = await verifyAccess(request, env);
    } catch (err) {
      return json({ erro: "acesso não autorizado" }, 401);
    }
    const email = identity.email;
    const isAdmin = adminList(env).includes(email);
    const route = url.pathname.replace(/\/+$/, "");

    try {
      if (route === "/api/me" && request.method === "GET") {
        return json({ email, admin: isAdmin });
      }
      if (route === "/api/meta" && request.method === "GET") {
        const r = await ghRaw(env, "base-atual-meta.json");
        if (!r.ok) return json({ erro: "meta indisponível" }, 404);
        return new Response(r.body, { headers: noStore({ "Content-Type": "application/json; charset=utf-8" }) });
      }
      if (route === "/api/base" && request.method === "GET") {
        const r = await ghRaw(env, "base-atual-latest.xlsx");
        if (!r.ok) return json({ erro: "base indisponível" }, 404);
        return new Response(r.body, {
          headers: noStore({
            "Content-Type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "Content-Disposition": 'attachment; filename="base-atual-metlife.xlsx"',
          }),
        });
      }
      if (route === "/api/log-access" && request.method === "POST") {
        const entry = {
          user: email,
          timestamp: new Date().toISOString(),
          ip: request.headers.get("CF-Connecting-IP") || "",
        };
        await appendLine(env, "logs/access-log.jsonl", entry, "log: " + entry.timestamp);
        return json({ ok: true });
      }
      if (route === "/api/upload-file" && request.method === "POST") {
        return await handleUpload(request, env, email);
      }
      if (route === "/api/admin/list" && request.method === "GET") {
        if (!isAdmin) return json({ erro: "somente administradores" }, 403);
        const [accesses, uploads] = await Promise.all([
          readJsonl(env, "logs/access-log.jsonl"),
          readJsonl(env, "uploads/index.jsonl"),
        ]);
        accesses.reverse();
        uploads.reverse();
        return json({ accesses, uploads });
      }
      if (route === "/api/admin/download" && request.method === "GET") {
        if (!isAdmin) return json({ erro: "somente administradores" }, 403);
        const key = url.searchParams.get("key") || "";
        if (!/^uploads\/[A-Za-z0-9._\-]+$/.test(key) || key === "uploads/index.jsonl") {
          return json({ erro: "arquivo inválido" }, 400);
        }
        const filename = safeName(url.searchParams.get("filename") || key.split("/").pop());
        const r = await ghRaw(env, key);
        if (!r.ok) return json({ erro: "arquivo não encontrado" }, 404);
        return new Response(r.body, {
          headers: noStore({
            "Content-Type": "application/octet-stream",
            "Content-Disposition": `attachment; filename="${filename}"`,
          }),
        });
      }
      return json({ erro: "rota não encontrada" }, 404);
    } catch (err) {
      return json({ erro: "falha interna: " + (err && err.message ? err.message : String(err)) }, 502);
    }
  },
};

// ---------- Cloudflare Access ----------

let certCache = { at: 0, keys: null };

async function verifyAccess(request, env) {
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) throw new Error("sem token");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("token malformado");
  const header = JSON.parse(b64urlText(parts[0]));
  const payload = JSON.parse(b64urlText(parts[1]));
  if (header.alg !== "RS256") throw new Error("algoritmo inesperado");

  const keys = await accessKeys(env);
  const jwk = keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error("chave desconhecida");
  const key = await crypto.subtle.importKey(
    "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]
  );
  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5", key, b64urlBytes(parts[2]),
    new TextEncoder().encode(parts[0] + "." + parts[1])
  );
  if (!ok) throw new Error("assinatura inválida");

  const now = Math.floor(Date.now() / 1000);
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!env.ACCESS_AUD || !auds.includes(env.ACCESS_AUD)) throw new Error("aud inválido");
  if (trimSlash(payload.iss) !== trimSlash(env.ACCESS_TEAM_DOMAIN)) throw new Error("emissor inválido");
  if (typeof payload.exp !== "number" || payload.exp < now) throw new Error("token expirado");
  if (typeof payload.nbf === "number" && payload.nbf > now + 60) throw new Error("token ainda não vale");
  if (!payload.email) throw new Error("token sem e-mail");
  return { email: String(payload.email).toLowerCase() };
}

async function accessKeys(env) {
  if (certCache.keys && Date.now() - certCache.at < 10 * 60 * 1000) return certCache.keys;
  const r = await fetch(trimSlash(env.ACCESS_TEAM_DOMAIN) + "/cdn-cgi/access/certs");
  if (!r.ok) throw new Error("não consegui buscar as chaves do Access");
  const data = await r.json();
  certCache = { at: Date.now(), keys: (data.keys || []).map(k => ({ ...k, alg: "RS256", ext: true })) };
  return certCache.keys;
}

// ---------- GitHub (repositório privado de dados) ----------

function ghUrl(env, path) {
  return `${trimSlash(env.GITHUB_API || "https://api.github.com")}/repos/${env.DATA_REPO}/contents/${path.split("/").map(encodeURIComponent).join("/")}`;
}

function ghHeaders(env, accept) {
  return {
    Authorization: "Bearer " + env.GITHUB_TOKEN,
    Accept: accept || "application/vnd.github+json",
    "User-Agent": "move-group-worker",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

async function ghRaw(env, path) {
  return fetch(ghUrl(env, path) + "?ref=" + encodeURIComponent(env.DATA_BRANCH || "main"), {
    headers: ghHeaders(env, "application/vnd.github.raw"),
  });
}

async function ghGetText(env, path) {
  const r = await fetch(ghUrl(env, path) + "?ref=" + encodeURIComponent(env.DATA_BRANCH || "main"), {
    headers: ghHeaders(env),
  });
  if (r.status === 404) return { text: "", sha: null };
  if (!r.ok) throw new Error("GitHub HTTP " + r.status);
  const data = await r.json();
  let text = "";
  if (data.content) {
    text = new TextDecoder().decode(b64Bytes(data.content.replace(/\n/g, "")));
  } else if (data.sha) {
    const raw = await ghRaw(env, path);
    text = await raw.text();
  }
  return { text, sha: data.sha || null };
}

async function ghPut(env, path, bytes, message, sha) {
  const body = { message, content: bytesToB64(bytes), branch: env.DATA_BRANCH || "main" };
  if (sha) body.sha = sha;
  const r = await fetch(ghUrl(env, path), {
    method: "PUT",
    headers: { ...ghHeaders(env), "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r;
}

async function appendLine(env, path, obj, message) {
  for (let i = 0; i < 4; i++) {
    const { text, sha } = await ghGetText(env, path);
    const next = (text && !text.endsWith("\n") ? text + "\n" : text) + JSON.stringify(obj) + "\n";
    const r = await ghPut(env, path, new TextEncoder().encode(next), message, sha);
    if (r.ok) return;
    if (r.status !== 409 && r.status !== 422) throw new Error("GitHub HTTP " + r.status);
  }
  throw new Error("conflito ao gravar " + path);
}

async function readJsonl(env, path) {
  const { text } = await ghGetText(env, path);
  return text.split("\n").filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

async function handleUpload(request, env, email) {
  const kind = (request.headers.get("X-Kind") || "").toLowerCase();
  if (!KINDS.has(kind)) return json({ erro: "tipo inválido" }, 400);
  const original = decodeHeader(request.headers.get("X-Filename") || "arquivo");
  if (!/\.(xlsx|xls|csv|zip)$/i.test(original)) return json({ erro: "extensão não permitida" }, 400);
  const len = Number(request.headers.get("Content-Length") || 0);
  if (len > MAX_UPLOAD_BYTES) return json({ erro: "arquivo grande demais" }, 413);
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (!bytes.length) return json({ erro: "arquivo vazio" }, 400);
  if (bytes.length > MAX_UPLOAD_BYTES) return json({ erro: "arquivo grande demais" }, 413);

  const ts = new Date().toISOString();
  const userTag = safeName(email.split("@")[0]) || "usuario";
  const path = `uploads/${ts.replace(/[:.]/g, "-")}_${userTag}_${kind}_${safeName(original)}`;
  const r = await ghPut(env, path, bytes, "upload: " + ts, null);
  if (!r.ok) throw new Error("GitHub HTTP " + r.status);
  await appendLine(env, "uploads/index.jsonl",
    { timestamp: ts, user: email, kind, filename: original, size: bytes.length, path },
    "upload index: " + ts);
  return json({ ok: true, path });
}

// ---------- utilitários ----------

function adminList(env) {
  return String(env.ADMIN_EMAILS || "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
}

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: noStore({ "Content-Type": "application/json; charset=utf-8" }),
  });
}

function noStore(h) {
  return { ...h, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
}

function safeName(s) {
  return String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 120);
}

function decodeHeader(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}

function trimSlash(s) { return String(s || "").replace(/\/+$/, ""); }

function b64urlBytes(s) {
  return b64Bytes(s.replace(/-/g, "+").replace(/_/g, "/"));
}
function b64urlText(s) { return new TextDecoder().decode(b64urlBytes(s)); }
function b64Bytes(s) {
  const pad = s.length % 4 ? "=".repeat(4 - (s.length % 4)) : "";
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}
