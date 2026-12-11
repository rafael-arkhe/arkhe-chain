# Arkhe Intra 0.1.0 — Windows x64

Perfil local de documentos, assinaturas e auditoria. Inclui Node, servidor web,
verificador WASM e providers Rust. Não requer SDK .NET, Node, Rust, Python ou pnpm
no computador de destino. Ollama e seu modelo são opcionais e instalados separadamente.
Não inclui o runtime PostgreSQL, os laboratórios ou a infraestrutura completa do Environment.

## Usar

Extraia o ZIP em uma pasta ou instale o MSI por usuário. Abra `Arkhe.exe` ou use:

```powershell
.\arkhe-cli.exe doctor
.\arkhe-cli.exe start
.\arkhe-cli.exe status
.\arkhe-cli.exe open
.\arkhe-cli.exe stop
.\arkhe-cli.exe backup C:\Backups\Arkhe-primeiro
```

`Arkhe.exe` inicia o serviço local e abre o navegador. Fechar o navegador não
encerra o servidor; use `arkhe-cli stop` ou o atalho Parar Arkhe. O acesso fica em
http://127.0.0.1:3003. Antes de atualizar ou desinstalar, pare o servidor.

Dados, credenciais, chaves e logs ficam em `%LOCALAPPDATA%\Arkhe\Intra`, com ACL
restrita ao usuário. `arkhe-cli data` mostra o caminho. Na primeira execução são
geradas três contas locais; consulte `credentials.json` nesse diretório.
Distribua as chaves somente aos respectivos responsáveis. Não há senha padrão.
O instalador não leva contas ou dados de desenvolvimento. Desinstalar preserva os dados.

Configure `ARKHE_PORT` para outra porta ou `ARKHE_INTRA_DATA_DIR` para outro
diretório privado antes de iniciar. O diretório de backup deve ser novo e externo
aos dados. O backup contém chaves privadas e recebe ACL restrita. Para restaurar,
pare o servidor e copie os arquivos do backup para um diretório privado vazio;
aponte `ARKHE_INTRA_DATA_DIR` para ele e inicie novamente.

O assistente usa o modelo e digest em `config/ollama.json`; `ARKHE_OLLAMA_CONFIG`
pode apontar para configuração própria. Rekor exige `ARKHE_REKOR_URL` e
`ARKHE_REKOR_PUBLIC_KEY_FILE` no ambiente antes de iniciar. Sem isso, publicação
fica bloqueada; criação e assinaturas locais continuam disponíveis.

Este perfil não implementa SSO, multitenancy ou checkpoint testemunhado.
Releases oficiais gerados pelo workflow `.github/workflows/windows-release.yml`
são assinados com certificado de editor em cofre de hardware em nuvem
(Azure Trusted Signing ou DigiCert KeyLocker) cobrindo `Arkhe.exe`,
`arkhe-cli.exe`, `bin/arkhe-ollama.exe`, `bin/arkhe-verify.exe`, o instalador
MSI e o pacote auto-atualizável Velopack (`Setup.exe` + feed `releases.stable.json`).
Chaves de assinatura nunca são expostas a pull requests.

## Atualizações automáticas e rollback

O feed de atualização publica `update-manifest.json` e `releases.stable.json`
com digests SHA-256 e metadados do certificado de editor. Antes de substituir
qualquer binário local, o atualizador (`arkhe-cli.exe update --check` /
`--apply`) verifica o digest SHA-256 e a assinatura Authenticode, encerra o
servidor local, preserva integralmente `%LOCALAPPDATA%\Arkhe\Intra` e executa
rollback automático caso o novo binário falhe no `doctor`.

## Gerar novamente

Requer Node 24, pnpm, Rust, .NET SDK 8, WiX 5.0.2 e Velopack CLI (`vpk`) na máquina de build.
Prepare o WASM com `pnpm ensure:wasm` e execute:

```powershell
dotnet tool install wix --version 5.0.2 --tool-path ops/local/packaging/tools
dotnet tool install vpk --version 0.0.1053 --tool-path ops/local/packaging/tools
python packaging/windows/build.py --version 0.1.0 --velopack --signing-provider azure-trusted-signing --require-signing
```

Para build local sem assinatura (somente desenvolvimento), omita `--require-signing`
e use `--signing-provider none`. A pasta de saída precisa estar ausente para evitar
mistura de versões. O build gera EXE, ZIP, MSI, feed Velopack, `update-manifest.json`
e `SHA256SUMS.json` em `dist`.

