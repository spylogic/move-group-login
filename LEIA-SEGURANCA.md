# Segurança do Move Group (Cloudflare Access)

O site e os dados passam a ser entregues por um único Worker (`move-group`), com o
Cloudflare Access na frente: só entra quem estiver na lista de e-mails autorizados,
com um código enviado na hora para o e-mail. Não existe mais `usuarios.xlsx`.

- `worker/index.js`: entrega `index.html`/`admin.html` e as rotas `/api/*`
  (base atual, envio de cópias, registro de acesso, gestão). Toda rota confere a
  assinatura do Access de novo; a Gestão só abre para os e-mails em `ADMIN_EMAILS`.
- Os dados continuam no repositório privado `spylogic/move-group-data`, acessado
  com o secret `GITHUB_TOKEN` (token fine-grained, Contents: Read and write, só nele).
- Testes: `npm install` e depois `bash test/run.sh` (servidor falso + Worker local + Chrome).
