# Chladni Dashboard v27 — integração local (`@arkhe/chladni-dashboard`)

O **Chladni Dashboard** é um painel web local usado para acompanhar, de forma visual e somente leitura, o estado de saúde do kernel Arkhe e a telemetria recebida pelo barramento Telegraph — sem conceder autoridade para aprovar ou executar ações críticas no núcleo do sistema.

Pré-visualização local em `http://127.0.0.1:7475` (veja [`package.json`](package.json)). Inicie a partir da raiz do monorepo com:

```bash
pnpm dev:chladni
```

O processo observa o barramento Telegraph em `127.0.0.1:7474` e consulta a saúde do kernel em `127.0.0.1:8788` usando credencial privada exclusivamente no servidor. O navegador e a conta do serviço legado não recebem essa credencial.

## Serviço legado no Windows e revisão em `deployment/`

Em instalações Windows legadas (`C:\Program Files\ArkheCathedral`), o serviço histórico expõe HTTP na porta `7473` e WebSocket na porta `7474` (v26.5). O código revisto para restringir ambos os listeners a `127.0.0.1` encontra-se em [`deployment/`](deployment/) e é aplicado apenas sob confirmação explícita por meio de [`install.ps1`](install.ps1).

### Aplicar ao serviço existente (Windows)

Em um terminal PowerShell **como Administrador**, na raiz do repositório, execute primeiro a verificação somente leitura:

```powershell
.\apps\chladni-dashboard\install.ps1 -CheckOnly
```

Após `PASS`, execute o mesmo comando sem `-CheckOnly`:

```powershell
.\apps\chladni-dashboard\install.ps1
```

O instalador identifica a tarefa agendada existente por suas ações, exige os hashes `SHA-256` esperados da versão base, valida Node 18+, cria backup antes de substituir arquivos, reinicia apenas o runtime identificado e verifica versão, hashes e os dois listeners. Em caso de falha, tenta restaurar os arquivos anteriores e reiniciar a tarefa. O script não altera ACLs nem cria contas ou tarefas; se não identificar exatamente uma tarefa e um processo, aborta antes de modificar qualquer arquivo.

Mantenha o observador na porta `7475` em execução para consultar a saúde agregada do kernel no serviço instalado. Sem o observador, a saúde aparece como indisponível e nenhuma autorização é inferida.

## Fronteiras e estado real

- A interface e o Telegraph **não** têm autoridade para autorizar trabalho no kernel. `ContainmentGate`, identidade `AKG-CBOR-v1` e persistência permanecem no núcleo Rust/PostgreSQL.
- Os selos `SHA3` e o `TemporalChain` legados não são provas `MMR` nem `ObjectDigest` nativos. A métrica `phi` é uma referência de inicialização e `DSA` vem da simulação legada.
- O barramento legado não publica evidência nativa, `WER` ou `MMR`; esses campos permanecem desconhecidos. A verificação criptográfica no navegador não está integrada neste painel.
- Os controles enviam comandos legados sem repetir escritas e sem afirmar execução confirmada.
- A revisão em [`deployment/`](deployment/) restringe origem, interfaces de rede (`127.0.0.1`), tamanho e frequência de mensagens, clientes, tópicos e histórico. O servidor HTTP aceita apenas leituras dos recursos permitidos, com CSP e validação de `Host`/`Origin`. Loopback não substitui autenticação de usuários locais.

O arquivo [`config/ports.json`](../../config/ports.json) na raiz registra as portas dos serviços locais e `pnpm inspect:ports` realiza sondagens locais sem imprimir credenciais.

## Validação

Execute a suíte automatizada e a checagem de orçamento de bundle a partir da raiz do repositório:

```bash
pnpm --filter @arkhe/chladni-dashboard check:budget
pnpm --filter @arkhe/chladni-dashboard test
```

A suíte cobre protocolo, limites numéricos, reconexão, servidor HTTP, isolamento de token e WebSocket real com rejeição de `Origin` inválida e frames excessivos. A versão corrigida do servidor Telegraph é testada em processo isolado, sem sobrescrever nenhum serviço instalado.
