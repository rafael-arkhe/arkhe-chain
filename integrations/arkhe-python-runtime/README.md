# Runtime Python do Arkhe

Integração executável de desenvolvimento: chamadas de ferramentas Python passam pelo
`ContainmentGate` Rust real; provas MMR offline usam `arkhe-verify-core` compilado para WASM.

O pacote `arkhe-verify-wasm` existente expõe uma ABI JavaScript `wasm-bindgen`.
Ele não pode ser instanciado com uma lista vazia de imports e objetos Python como na
proposta conceitual. `bridge` adiciona uma ABI sem imports e versionada JSON-em-memória
para Wasmtime sem alterar aquele pacote de navegador nem duplicar criptografia.
A API Python do Wasmtime está documentada em https://bytecodealliance.github.io/wasmtime-py/.

## Compilar e testar

A partir da raiz do repositório (Rust e Python 3.11+ obrigatórios):

```powershell
rustup target add wasm32-unknown-unknown
cargo build -p arkhe-python-bridge --lib --target wasm32-unknown-unknown --release
cargo build -p arkhe-python-bridge --bin arkhe-python-gate
python -m pip install -e './integrations/arkhe-python-runtime[api,test]'
cargo test -p arkhe-python-bridge
python -m pytest integrations/arkhe-python-runtime/tests -q
```

## Executar o exemplo FastAPI

```powershell
$env:ARKHE_GATE_BIN = (Resolve-Path target/debug/arkhe-python-gate.exe).Path
$env:ARKHE_VERIFY_WASM = (Resolve-Path target/wasm32-unknown-unknown/release/arkhe_python_bridge.wasm).Path
# Raiz de confiança apenas para exemplo, a partir da fixture de três folhas gerada em Rust e versionada.
$fixture = Get-Content integrations/arkhe-python-runtime/tests/mmr_fixture.json -Raw | ConvertFrom-Json
$env:ARKHE_TRUSTED_ROOT = -join ($fixture.root | ForEach-Object { '{0:x2}' -f $_ })
python -m uvicorn fastapi_agent:create_app --factory --app-dir integrations/arkhe-python-runtime/examples --host 127.0.0.1
```

`POST /agent/simulate` com `{"value":7}` retorna `{"simulated_value":14}`
após o Rust permitir a intenção `Simulate`. `POST /verify-mmr-proof` aceita
`leaf_hex`, `leaf_count` e `proof` (a lista Rust `ProofStep`). A folha são
bytes brutos, não uma folha pré-hasheada; o verificador aplica o prefixo de domínio existente.
A raiz deve vir de configuração confiável da aplicação. Inclusão por si só não
estabelece proveniência da raiz, autoridade de ação nem corretude de uma computação.

## Integração com agentes

```python
from arkhe_agent_guard import guarded_tool
from arkhe_verify import LocalDevGate

gate = LocalDevGate("/absolute/path/to/arkhe-python-gate")


# With LangChain, put @tool above @guarded_tool, then use tool.ainvoke(...).
@guarded_tool(gate, intent_type="Simulate")
async def simulate(value: int):
    return value * 2
```

O decorador suporta argumentos nomeados compatíveis com JSON, incluindo padrões.
Ele captura um snapshot dos argumentos antes da autorização e executa o mesmo snapshot.
Ferramentas síncronas rodam em uma thread worker. Rejeição, respostas malformadas, timeouts e
erros do adaptador impedem a execução da ferramenta. O executável é configuração local confiável;
nunca obtenha seu caminho nem o mapeamento ferramenta-para-intenção de um LLM ou chamador de API.

## Limites explícitos

O adaptador local usa o `DevPolicyResolver` existente e não fornece evidência de
worker. Permite apenas `DraftDocument`, `QueryKnowledgeBase` e `Simulate`.
Ações protegidas são rejeitadas. Uma ferramenta rotulada `Simulate` não deve ter efeitos
colaterais protegidos; o decorador não consegue inferir a semântica de uma função. Produção exige
registro confiável de ferramentas, política real de governança, evidência admitida, autenticação
de chamador e o journal durável antes de habilitar ações protegidas.

`authorization_ref` é a referência de digest do kernel, não uma prova assinada de autorização.
A identidade aleatória por chamada não fornece idempotência de retentativa.
Esta fatia não adiciona journal PostgreSQL, ancoragem WormGraph, serviço HTTP de gate,
nó nativo n8n nem verificação de alucinação. Entradas estruturadas de log
correlacionam referências de autorização, mas não são recibos criptográficos de execução.

Chamadas WASM têm limite de 64 KiB por requisição, limite de 32 MiB de memória, combustível de instruções,
zero imports e uma store limpa por chamada. O arquivo WASM fornecido é um artefato de build
confiável. A ABI v1 retorna `1` para válido, `0` para divergência de raiz e `-1` para codificação
inválida. A semântica existente de prova do núcleo é preservada.
