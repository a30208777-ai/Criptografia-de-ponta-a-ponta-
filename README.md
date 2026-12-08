# Criptografia-de-ponta-a-ponta-
This is a code that allows the use of encryption; otherwise, all data is encrypted and sent to our databases where only two people (the company and the user) can use it Key 

## Como funciona
- `e2ee.py` — cifra/decifra. X25519 + ML-KEM-1024 (pós-quântico) → HKDF → embaralhamento de bytes → AES-256-GCM → ChaCha20-Poly1305 → AES-256-GCM-SIV. O remetente assina (Ed25519 + ML-DSA-65, as duas precisam valer) antes de cifrar.
- `supabase/schema.sql` — registro com **só chaves públicas**, uma ativa por empresa, revogação e lista de IPs banidos. Aplique no projeto Supabase.
- `keymanager.py` + `.github/workflows/keys.yml` — GitHub Actions: cria empresa+chave, varre o GitHub a cada 6h atrás de `E2EE-PRIV-<id>`, e ao achar: revoga, gera chave nova, entrega a privada por HTTPS na produção da empresa e envia e-mail ao dono.
- `e2ee-conect.py` — cliente: `setup`, `enc EMPRESA`, `dec`. Usar chave revogada bane o IP.

- `android/` + `e2ee.apk` — app Android (Kotlin + BouncyCastle), mesmo formato de bytes do Python (testado nos dois sentidos). Compila no Actions (`apk.yml`). O APK está assinado com chave de debug: instalável, mas troque por keystore própria antes de publicar. Não foi testado em aparelho.

Secrets do GitHub: só `SUPABASE_URL` e `SUPABASE_SERVICE_KEY`. A configuração de e-mail fica no **Vault do Supabase**
(nomes: `smtp_host`, `smtp_port`, `smtp_user`, `smtp_pass`, `mail_from`, `site_url`), lida pela função `mail_config()` que só a `service_role` executa.
O e-mail do dono vem de `companies.email`. Criar um segredo no Vault (SQL Editor do Supabase): `select vault.create_secret('valor', 'smtp_host');`
Requer `cryptography>=47` (ML-KEM/ML-DSA). Testes: `python e2ee.py test; python test_keymanager.py; python test_conect.py`.

## Vigilância automática (Render + Edge Function)
- `render/api.py` é uma API web (Render, plano free) com `GET /health` e `POST /scan` (header `x-render-secret`). Ela chama `render/scanner.py`, que busca no GitHub público o texto `E2EE-PRIV-` e confere se há uma chave privada completa.
- Se achar, chama a Edge Function **`internet-explorer-render`** (`supabase/functions/internet-explorer-render/index.ts`). Ela só age se a chave privada vazada derivar de fato para o `key_id` informado (evita rotação forçada com arquivo falso). Aí revoga, cria a chave nova, entrega na `deliver_url` da empresa e manda o e-mail (SMTP pelo Vault; use porta **465**, o Supabase bloqueia 25 e 587 nas Edge Functions).
- Autenticação: header `x-render-secret` = secret `RENDER_SECRET` (mesmo valor no Supabase e no Render). Sem o secret a função responde 401.
- No Render: `GITHUB_TOKEN` (PAT sem escopos), `FUNCTION_URL`, `RENDER_SECRET`, `OWN_REPO`. O plano free dorme após 15 min sem tráfego: chame `POST /scan` a cada 5 min de fora (ex.: cron-job.org) para manter a vigilância.
- Limite: só varre a busca de código do GitHub (branch padrão de repositórios públicos).

## Site (GitHub Pages)
- `site/`: o cadastro chama a Edge Function `create-company`: **o banco gera a chave** e a entrega (POST, https) na produção que o usuário digitou; só então registra a pública (limite de 5 cadastros/hora por IP). A privada e o token nunca passam pelo navegador nem ficam no banco. Se a produção não responder 2xx, nada é cadastrado.
- **Limite de 2 portadores por chave** (`supabase/migrations/honeytoken_limit.sql`): o dono e o site da empresa. Um 3º dispositivo que consulta a chave recebe uma **chave-isca** `e…RR…o…r…` (32 caracteres, pública falsa de 3584 bytes, estável por dispositivo). Quem usa a isca (`use_key`/`lookup_key`/`key_status`) é banido por **IP e dispositivo**. Uso de chave revogada também bane.
- **Dispositivo ≠ MAC de verdade:** o servidor não enxerga o MAC por HTTP. O cliente Python manda `sha256(MAC)`; o site e o app mandam um id aleatório guardado no aparelho. Quem apaga esse id volta como "novo dispositivo" (mas o ban por IP continua).
- Ao entrar (com o arquivo `.key` lido localmente), o site consulta `key_status`. Se a chave foi exposta e substituída, redireciona para
  `?error=chaveex&chave=<id antigo>&chave-b=<id novo>&container=yaerrasdeletefgucomquifubaom&iduser=<3 dígitos aleatórios><e-mail>`.
  `chave` e `chave-b` são os **identificadores** (key_id) das chaves, nunca chaves privadas.
- Build: `cd site && npm ci && npm run build`. Teste: `node test/e2e.mjs` (Chromium + Supabase real).
- Limite: o e-mail digitado não é verificado (qualquer pessoa pode cadastrar qualquer e-mail).

- **Chave pública (site):** o botão "Chave pública" mostra o *AVISO DE 0 PROTEÇÃO*. Com **ok**, a Edge Function `make-public` (pedido assinado em Ed25519 no navegador com a chave privada, válido por 5 min) marca a chave como `public_mode`: sem limite de portadores, sem ban, tratada como comprometida (revogada), e cria uma chave nova **só privada** entregue na produção. Com **não irei continuar**, nada é enviado. Se a produção não aceitar a chave nova, nada muda.

- `producao/`: serviço de exemplo no Render que faz o papel da **produção de uma empresa**. Recebe a chave que o banco gera em `POST /e2ee/<DELIVERY_SECRET>` (essa é a URL cadastrada no site), valida que a privada bate com o `key_id` e passa a cifrar/decifrar (`/enc`, `/dec`, protegidos por `x-admin-key`) como um dos 2 portadores da chave. Para a chave sobreviver a reinícios do plano free, defina `RENDER_API_KEY` e `RENDER_SERVICE_ID` (ela é guardada nas env vars do próprio serviço). Teste: `python3 producao/test_app.py`.

- **Rotação diária:** todo dia às 23:50 (Brasília) o workflow `keys` roda `keymanager.py daily`: gera uma chave nova por empresa e **entrega primeiro** na produção; só se ela aceitar a chave antiga é revogada (`revoke_reason = 'daily'`). Se a produção recusar, a chave antiga fica e a troca é tentada no dia seguinte (o job falha para você ver). Quem ainda usa a chave antiga **não é banido**: o cliente, o app e o site mostram "chave e2ee (ponta a ponta) foi regenerada, saia do app e entre de novo — Assinatura: one mapas officeal". Assinaturas antigas continuam verificáveis. Chaves em modo público ficam fora da rotação. Para rodar agora: Actions → keys → Run workflow → `daily`.

- **Modo envio (APK + `producao/`)**: chave de **uso único** dos dois lados, sem Supabase e sem registro. O app cria a sua (`create-key`, só na memória, nunca nas prefs, no Supabase ou na empresa); a produção cria a dela só para aquele envio (`POST /envio/abrir`, vale 2 min). O app cifra e assina com a sua, **apaga** a sua e manda (`POST /envio/enviar`); a produção **remove** a dela *antes* de decifrar, então uma chave nunca serve para duas tentativas, nem se a mensagem vier adulterada. Depois a produção processa (hoje guarda as últimas 50 em memória, `GET /inbox` com `x-admin-key`). Resultado: sigilo futuro, porque vazar qualquer chave de longo prazo depois não abre o que foi enviado. `ENVIO_KEY` (opcional) exige o header `x-send-key` do app. A chave da chave de uso único do app prova só a integridade do envio, não quem é o remetente. A autenticidade da chave do servidor vem do HTTPS da URL digitada.

- **30 camadas novas (v4)** dentro das 3 cifras AEAD, na mensagem já assinada (`e2ee.py` e `E2ee.kt`, mesmo formato):
  - **Camada 0, troca de letras**: cada byte vira um símbolo grego/cirílico (ex.: `a=π`, `A=÷` como exemplo; a tabela real é embaralhada por chave e por mensagem), 2 bytes em UTF-8.
  - **Camadas 1 a 29**: nove tipos reversíveis (xor com fluxo ChaCha20, soma modular, S-box, rotação de bits, embaralhar posições, inverter blocos, xor encadeado, soma encadeada, nibbles + xor) repetidos com chaves diferentes, todas derivadas do segredo do KEM (HKDF `e2ee-v4-camadas`).
  - **Tabela da empresa**: cada produção guarda uma *seed* de 32 bytes (`E2EE_TABELA`) que entra na chave da camada 0; ela nunca vai ao Supabase nem ao arquivo da chave privada (se a `.key` vazar, a tabela não vaza junto). A seed viaja só dentro do payload cifrado, para o destinatário desfazer.
  - **Formato v4 não lê mensagens v3** (cifradas antes desta versão). Cliente Python, app e produção precisam estar na mesma versão.
  - **Segurança real:** estas camadas são clássicas (ofuscação em profundidade). A proteção vem do KEM híbrido (X25519 + ML-KEM-1024), das assinaturas e das 3 cifras AEAD; as 30 camadas não enfraquecem nada, mas não contam como força criptográfica extra.
