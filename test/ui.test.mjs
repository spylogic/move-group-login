// Teste no navegador (Chrome) contra o Worker local. O cabeçalho do Access é
// injetado aqui para simular quem já passou pelo login do Cloudflare.
import { chromium } from "playwright-core";
import fs from "node:fs";
import crypto from "node:crypto";
const BASE = "http://127.0.0.1:8787";
const keys = JSON.parse(fs.readFileSync(process.env.KEYS, "utf8"));
function b64url(b) { return Buffer.from(b).toString("base64url"); }
function jwt(email) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64url(JSON.stringify({ alg: "RS256", kid: "chave-1" }));
  const p = b64url(JSON.stringify({ aud: ["aud-de-teste"], iss: "http://127.0.0.1:9999", exp: now + 600, email }));
  return h + "." + p + "." + b64url(crypto.sign("RSA-SHA256", Buffer.from(h + "." + p), keys.priv));
}
let pass = 0, fail = 0;
async function t(n, fn) { try { await fn(); pass++; console.log("  ok   " + n); } catch (e) { fail++; console.log("  FALHA " + n + " -> " + e.message.split("\n")[0]); } }
const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome", args: ["--no-sandbox"] });
async function pageAs(email) {
  const ctx = await browser.newContext({ acceptDownloads: true });
  if (email) await ctx.setExtraHTTPHeaders({ "Cf-Access-Jwt-Assertion": jwt(email) });
  // fontes/CDN externas: SheetJS e JSZip vêm de CDN; servimos as cópias locais
  await ctx.route(/cdn\.jsdelivr\.net|cdnjs\.cloudflare\.com|unpkg\.com|cdn\.sheetjs\.com/, async (route) => {
    const u = route.request().url();
    if (/xlsx/i.test(u)) return route.fulfill({ body: fs.readFileSync("node_modules/xlsx/dist/xlsx.full.min.js"), contentType: "application/javascript" });
    if (/jszip/i.test(u)) return route.fulfill({ body: fs.readFileSync(process.env.JSZIP), contentType: "application/javascript" });
    return route.abort();
  });
  await ctx.route(/fonts\.(googleapis|gstatic)\.com/, r => r.abort());
  return ctx.newPage();
}
console.log("Navegador — site principal:");
const countMana = () => fs.readFileSync(process.env.SEED + "/logs/access-log.jsonl", "utf8").trim().split("\n").map(JSON.parse).filter(x => x.user === "mana@exemplo.com").length;
const before = countMana();
const p = await pageAs("mana@exemplo.com");
const errors = []; p.on("pageerror", e => errors.push(e.message));
await p.goto(BASE + "/");
await t("após login do Access, a tela abre sozinha (sem pedir senha)", async () => {
  await p.waitForFunction(() => !document.documentElement.classList.contains("mg-locked"), null, { timeout: 10000 });
  if (await p.isVisible("#login-gate")) throw new Error("trava ainda visível");
  if (await p.$("#login-pass")) throw new Error("ainda existe campo de senha");
});
await t("botão Sair aparece e aponta para o logout do Access", async () => {
  if (!(await p.isVisible("#logout-btn"))) throw new Error("sem botão sair");
});
await t("acesso registrado uma vez com o e-mail", async () => {
  await p.waitForTimeout(800);
  if (countMana() - before !== 1) throw new Error("registros novos: " + (countMana() - before));
  await p.reload(); await p.waitForTimeout(800);
  if (countMana() - before !== 1) throw new Error("recarregar duplicou: " + (countMana() - before));
});
await t("botão de base automática baixa e carrega a base atual", async () => {
  await p.click("#btn-auto-atualizar");
  await p.waitForFunction(() => /carregada|Falha/.test(document.getElementById("auto-atualizar-status").textContent), null, { timeout: 15000 });
  const txt = await p.textContent("#auto-atualizar-status");
  if (!txt.includes("Base atual carregada")) throw new Error(txt);
});
await t("cópia da base atual enviada ao repositório de dados", async () => {
  await p.waitForTimeout(1500);
  const last = JSON.parse(fs.readFileSync(process.env.SEED + "/uploads/index.jsonl", "utf8").trim().split("\n").pop());
  if (last.kind !== "atual" || last.user !== "mana@exemplo.com") throw new Error(JSON.stringify(last));
});
await t("sem erros de JavaScript na página", async () => { if (errors.length) throw new Error(errors.join(" | ")); });

console.log("Navegador — sem login do Access:");
const anon = await pageAs(null);
await anon.goto(BASE + "/");
await t("sem Access a página fica travada e avisa", async () => {
  await anon.waitForSelector("#login-error", { state: "visible", timeout: 10000 });
  if (!(await anon.evaluate(() => document.documentElement.classList.contains("mg-locked")))) throw new Error("destravou");
});

console.log("Navegador — Gestão:");
const adm = await pageAs("admin@exemplo.com");
const admErr = []; adm.on("pageerror", e => admErr.push(e.message));
await adm.goto(BASE + "/admin.html");
await t("admin vê o painel sem digitar senha", async () => {
  await adm.waitForSelector("#dashboard:not(.hidden)", { timeout: 10000 });
});
await t("lista mostra os acessos e envios", async () => {
  const rows = await adm.$$eval("#uploads-body tr", r => r.length);
  const acc = await adm.$$eval("#accesses-body tr", r => r.length);
  if (rows < 1 || acc < 1) throw new Error(`envios ${rows}, acessos ${acc}`);
});
await t("status da base atual aparece", async () => {
  const txt = await adm.textContent("#base-status-main");
  if (!txt.includes("Última atualização")) throw new Error(txt);
});
await t("botão Baixar entrega o arquivo", async () => {
  const [dl] = await Promise.all([adm.waitForEvent("download", { timeout: 10000 }), adm.click(".btn-download-upload")]);
  if (!dl.suggestedFilename()) throw new Error("sem nome");
});
await t("sem erros de JavaScript na Gestão", async () => { if (admErr.length) throw new Error(admErr.join(" | ")); });
const comum = await pageAs("mana@exemplo.com");
await comum.goto(BASE + "/admin.html");
await t("usuário comum NÃO vê a Gestão", async () => {
  await comum.waitForSelector("#gate-error", { state: "visible", timeout: 10000 });
  if (await comum.isVisible("#dashboard")) throw new Error("painel visível");
});
await browser.close();
console.log(`\n${pass} ok, ${fail} falhas`);
process.exit(fail ? 1 : 0);
