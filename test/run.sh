#!/usr/bin/env bash
# Sobe o servidor falso + o Worker local e roda os testes. Uso: bash test/run.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
node -e '
const c=require("crypto"),fs=require("fs");
const a=c.generateKeyPairSync("rsa",{modulusLength:2048}), b=c.generateKeyPairSync("rsa",{modulusLength:2048});
const jwk={...a.publicKey.export({format:"jwk"}),kid:"chave-1",alg:"RS256",use:"sig"};
fs.writeFileSync(process.argv[1]+"/jwk.json",JSON.stringify(jwk));
fs.writeFileSync(process.argv[1]+"/keys.json",JSON.stringify({priv:a.privateKey.export({type:"pkcs8",format:"pem"}),rogue:b.privateKey.export({type:"pkcs8",format:"pem"})}));
' "$WORK"
SEED="$WORK/data"; mkdir -p "$SEED/logs" "$SEED/uploads"
echo '{"status":"ok","updatedAt":"2026-12-17T06:00:00.000Z","sizeBytes":2097152}' > "$SEED/base-atual-meta.json"
node -e '
const X=require(process.argv[2]+"/node_modules/xlsx");
function cpf(n){const d=String(n).padStart(9,"0").split("").map(Number);for(const len of [9,10]){let s=0;for(let i=0;i<len;i++)s+=d[i]*(len+1-i);let r=(s*10)%11;d.push(r===10?0:r);}return d.join("");}
const rows=[["NOME DO ASSOCIADO","Nº DO CPF","STATUS"]];
for(let i=1;i<=40000;i++)rows.push(["PESSOA FICTICIA "+i,cpf(100000000+i*7919),"ATIVO"]);
const wb=X.utils.book_new();X.utils.book_append_sheet(wb,X.utils.aoa_to_sheet(rows),"Base");
X.writeFile(wb,process.argv[1]);' "$SEED/base-atual-latest.xlsx" "$REPO"   # planilha sintética >1 MB, CPFs fictícios
echo '{"user":"Admin","timestamp":"2026-10-07T19:04:48.276Z","ip":"1.2.3.4"}' > "$SEED/logs/access-log.jsonl"
echo '{"timestamp":"2026-10-07T19:16:05.010Z","user":"mana","kind":"atual","filename":"base.xlsx","size":5,"path":"uploads/a.xlsx"}' > "$SEED/uploads/index.jsonl"
echo "teste" > "$SEED/uploads/a.xlsx"
node "$REPO/test/mock-server.mjs" 9999 "$SEED" "$WORK/jwk.json" & MOCK_PID=$!
printf 'GITHUB_TOKEN=token-de-teste\n' > "$REPO/.dev.vars"
cd "$REPO"
npx wrangler dev --port 8787 --ip 127.0.0.1 \
  --var ACCESS_TEAM_DOMAIN:http://127.0.0.1:9999 --var ACCESS_AUD:aud-de-teste \
  --var ADMIN_EMAILS:admin@exemplo.com --var GITHUB_API:http://127.0.0.1:9999 \
  > "$WORK/wrangler.log" 2>&1 & WR_PID=$!
trap 'kill $MOCK_PID $WR_PID 2>/dev/null || true; pkill -f "$REPO/node_modules/.*(wrangler|workerd)" 2>/dev/null || true; rm -f "$REPO/.dev.vars"' EXIT
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:8787/ && break; sleep 1; done
KEYS="$WORK/keys.json" SEED="$SEED" node "$REPO/test/api.test.mjs"
KEYS="$WORK/keys.json" SEED="$SEED" JSZIP="$REPO/node_modules/jszip/dist/jszip.min.js" node "$REPO/test/ui.test.mjs"
