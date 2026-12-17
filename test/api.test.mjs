// Testes do Worker rodando localmente (wrangler dev) contra o servidor falso.
import fs from "node:fs";
import crypto from "node:crypto";

const BASE = process.env.BASE || "http://127.0.0.1:8787";
const MOCK = process.env.MOCK || "http://127.0.0.1:9999";
const keys = JSON.parse(fs.readFileSync(process.env.KEYS, "utf8"));
const AUD = "aud-de-teste";

function b64url(b) { return Buffer.from(b).toString("base64url"); }
function jwt(claims, keyPem = keys.priv, kid = "chave-1") {
  const now = Math.floor(Date.now() / 1000);
  const payload = { aud: [AUD], iss: MOCK, iat: now, nbf: now, exp: now + 600, ...claims };
  const h = b64url(JSON.stringify({ alg: "RS256", kid, typ: "JWT" }));
  const p = b64url(JSON.stringify(payload));
  const sig = crypto.sign("RSA-SHA256", Buffer.from(h + "." + p), keyPem);
  return h + "." + p + "." + b64url(sig);
}
const admin = jwt({ email: "Admin@Exemplo.com" });
const comum = jwt({ email: "mana@exemplo.com" });

let pass = 0, fail = 0;
async function t(nome, fn) {
  try { await fn(); pass++; console.log("  ok   " + nome); }
  catch (e) { fail++; console.log("  FALHA " + nome + " -> " + e.message); }
}
function eq(a, b) { if (a !== b) throw new Error(`esperado ${b}, veio ${a}`); }
const get = (p, tok, h = {}) => fetch(BASE + p, { headers: tok ? { "Cf-Access-Jwt-Assertion": tok, ...h } : h });

console.log("Sem login / login inválido é bloqueado:");
for (const p of ["/api/me", "/api/meta", "/api/base", "/api/admin/list"]) {
  await t(`sem token ${p} -> 401`, async () => eq((await get(p)).status, 401));
}
await t("token de outra chave (falsificado) -> 401", async () => eq((await get("/api/base", jwt({ email: "x@y.com" }, keys.rogue))).status, 401));
await t("token expirado -> 401", async () => eq((await get("/api/base", jwt({ email: "mana@exemplo.com", exp: 1 }))).status, 401));
await t("token de outra aplicação (aud) -> 401", async () => eq((await get("/api/base", jwt({ email: "mana@exemplo.com", aud: ["outra"] }))).status, 401));
await t("token de outro emissor -> 401", async () => eq((await get("/api/base", jwt({ email: "mana@exemplo.com", iss: "https://mal.cloudflareaccess.com" }))).status, 401));
await t("token adulterado (troca e-mail) -> 401", async () => {
  const [h, , s] = comum.split(".");
  const p = b64url(JSON.stringify({ aud: [AUD], iss: MOCK, exp: 9999999999, email: "admin@exemplo.com" }));
  eq((await get("/api/admin/list", h + "." + p + "." + s)).status, 401);
});
await t("upload sem token -> 401", async () => eq((await fetch(BASE + "/api/upload-file", { method: "POST", body: "x" })).status, 401));
await t("log sem token -> 401", async () => eq((await fetch(BASE + "/api/log-access", { method: "POST" })).status, 401));

console.log("Usuário comum logado:");
await t("/api/me devolve e-mail e admin=false", async () => {
  const j = await (await get("/api/me", comum)).json();
  eq(j.email, "mana@exemplo.com"); eq(j.admin, false);
});
await t("/api/meta devolve o JSON da base", async () => {
  const j = await (await get("/api/meta", comum)).json(); eq(j.status, "ok");
});
await t("/api/base devolve a planilha inteira, sem cache", async () => {
  const r = await get("/api/base", comum);
  eq(r.status, 200);
  const buf = Buffer.from(await r.arrayBuffer());
  eq(buf.equals(fs.readFileSync(process.env.SEED + "/base-atual-latest.xlsx")), true);
  eq(r.headers.get("cache-control"), "no-store");
});
await t("comum NÃO abre a lista da gestão -> 403", async () => eq((await get("/api/admin/list", comum)).status, 403));
await t("comum NÃO baixa arquivos da gestão -> 403", async () => eq((await get("/api/admin/download?key=uploads/a.xlsx", comum)).status, 403));
await t("registro de acesso grava e-mail real (não o que o navegador diz)", async () => {
  const r = await fetch(BASE + "/api/log-access", { method: "POST", headers: { "Cf-Access-Jwt-Assertion": comum, "Content-Type": "application/json" }, body: JSON.stringify({ user: "fingindo-ser-admin" }) });
  eq(r.status, 200);
  const last = fs.readFileSync(process.env.SEED + "/logs/access-log.jsonl", "utf8").trim().split("\n").pop();
  eq(JSON.parse(last).user, "mana@exemplo.com");
});
let uploadedPath;
await t("envio de cópia (nome com acento) grava arquivo e índice", async () => {
  const body = crypto.randomBytes(3 * 1024 * 1024);
  const r = await fetch(BASE + "/api/upload-file", { method: "POST", headers: { "Cf-Access-Jwt-Assertion": comum, "X-Kind": "futura", "X-Filename": encodeURIComponent("Movimentação 17122026.zip") }, body });
  eq(r.status, 200);
  uploadedPath = (await r.json()).path;
  eq(Buffer.from(fs.readFileSync(process.env.SEED + "/" + uploadedPath)).equals(body), true);
  const last = JSON.parse(fs.readFileSync(process.env.SEED + "/uploads/index.jsonl", "utf8").trim().split("\n").pop());
  eq(last.filename, "Movimentação 17122026.zip"); eq(last.user, "mana@exemplo.com"); eq(last.kind, "futura"); eq(last.size, body.length);
});
await t("dois envios ao mesmo tempo não perdem linhas do índice", async () => {
  const before = fs.readFileSync(process.env.SEED + "/uploads/index.jsonl", "utf8").trim().split("\n").length;
  const send = n => fetch(BASE + "/api/upload-file", { method: "POST", headers: { "Cf-Access-Jwt-Assertion": comum, "X-Kind": "atual", "X-Filename": `base-${n}.xlsx` }, body: "conteudo " + n });
  const rs = await Promise.all([send(1), send(2)]);
  rs.forEach(r => eq(r.status, 200));
  eq(fs.readFileSync(process.env.SEED + "/uploads/index.jsonl", "utf8").trim().split("\n").length, before + 2);
});
await t("envio com tipo inválido -> 400", async () => eq((await fetch(BASE + "/api/upload-file", { method: "POST", headers: { "Cf-Access-Jwt-Assertion": comum, "X-Kind": "outro", "X-Filename": "a.xlsx" }, body: "x" })).status, 400));
await t("envio de extensão não permitida (.html) -> 400", async () => eq((await fetch(BASE + "/api/upload-file", { method: "POST", headers: { "Cf-Access-Jwt-Assertion": comum, "X-Kind": "atual", "X-Filename": "a.html" }, body: "x" })).status, 400));

console.log("Administrador logado (Gestão):");
await t("/api/me admin=true (e-mail sem diferenciar maiúsculas)", async () => eq((await (await get("/api/me", admin)).json()).admin, true));
await t("/api/admin/list devolve acessos e envios, mais recentes primeiro", async () => {
  const j = await (await get("/api/admin/list", admin)).json();
  eq(j.accesses[0].user, "mana@exemplo.com");
  eq(j.uploads.length >= 4, true);
  eq(j.uploads.some(u => u.path === uploadedPath), true);
});
await t("/api/admin/download baixa o arquivo enviado", async () => {
  const r = await get("/api/admin/download?key=" + encodeURIComponent(uploadedPath) + "&filename=" + encodeURIComponent("Movimentação 17122026.zip"), admin);
  eq(r.status, 200);
  eq(Buffer.from(await r.arrayBuffer()).equals(fs.readFileSync(process.env.SEED + "/" + uploadedPath)), true);
  eq(r.headers.get("content-disposition").includes("Movimentacao-17122026.zip"), true);
});
await t("download fora da pasta uploads (../, base, segredos) -> 400", async () => {
  for (const k of ["../x", "base-atual-latest.xlsx", "uploads/../logs/access-log.jsonl", ".github/workflows/atualizar-base.yml", "uploads/index.jsonl"]) {
    eq((await get("/api/admin/download?key=" + encodeURIComponent(k), admin)).status, 400);
  }
});

console.log("Arquivos do site:");
await t("/ entrega o site (index.html novo, sem workers.dev)", async () => {
  const r = await fetch(BASE + "/"); eq(r.status, 200);
  const h = await r.text(); eq(h.includes("<title>Move Group</title>"), true); eq(h.includes("workers.dev"), false); eq(h.includes("usuarios.xlsx"), false);
});
await t("/admin.html entrega a Gestão nova", async () => {
  const h = await (await fetch(BASE + "/admin.html")).text(); eq(h.includes("Move Group — Gestão"), true); eq(h.includes("X-Admin-Password"), false);
});
for (const p of ["/usuarios.xlsx", "/wrangler.jsonc", "/worker/index.js", "/.github/workflows/atualizar-base.yml", "/package.json", "/test/api.test.mjs", "/.dev.vars", "/.git/config"]) {
  await t(`${p} NÃO é servido`, async () => {
    const r = await fetch(BASE + p);
    const txt = await r.text();
    if (r.status === 200 && !txt.includes("<title>Move Group")) throw new Error("servido! status 200");
  });
}
await t("token do GitHub nunca vai para o navegador", async () => {
  const all = [await (await fetch(BASE + "/")).text(), await (await fetch(BASE + "/admin.html")).text(), await (await get("/api/meta", comum)).text()];
  eq(all.some(x => x.includes("token-de-teste")), false);
});

console.log(`\n${pass} ok, ${fail} falhas`);
process.exit(fail ? 1 : 0);
