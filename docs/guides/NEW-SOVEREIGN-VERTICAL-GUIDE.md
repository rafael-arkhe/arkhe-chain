# Guia de Replicação: Como Criar um Vertical Soberano no `arkhe-aegis`

**Status:** Documento de Lições Práticas  
**Baseado em:** Vertical [`inteligencia-soberana`](file:///d:/arkhe/arkhe-aegis/aegis/verticals/inteligencia-soberana/README.md) (SADI-ABIN v5)  
**Validado em:** `2026-12-20` via `aegis.exe vertical listar` (**exit 0**, `rustc 1.98.1`)

---

## 1. Visão Geral

Este guia registra **exatamente o que funcionou e o que quebrou na prática** ao criar o primeiro vertical soberano de alta criticidade no `arkhe-aegis`. Não é especificação teórica — é o caminho real, com erros capturados pelo parser e suas correções.

**Saída real confirmada pelo CLI:**
```text
hotelaria        v1   Operação Hoteleira           4 tipo(s), 4 acao(oes), 1 pagina(s), 10 dado(s)
inteligencia-soberana v1   Inteligência Soberana (SADI-ABIN v5) 9 tipo(s), 5 acao(oes), 1 pagina(s), 9 dado(s)
portaria-acesso  v1   Controle de Acesso           7 tipo(s), 3 acao(oes), 4 pagina(s), 3 dado(s)
```

---

## 2. Pré-Requisitos

### 2.1 Toolchain Rust
- Os crates `aegis/*` usam `edition = "2024"` e exigem **`rustc 1.97+`**.
- Se o repositório raiz fixar versão anterior no `rust-toolchain.toml` (ex.: `1.96.0`), rode o `aegis` com override explícito sem alterar o toolchain raiz:
  ```powershell
  cargo +1.98.1 run --manifest-path "d:\arkhe\arkhe-aegis\Cargo.toml" -p aegis -- vertical listar "d:\arkhe\arkhe-aegis\aegis\verticals"
  ```

### 2.2 Schema Nativo (Referência Real)
- **Idioma:** português (`id`, `versao`, `titulo`, `licenca`, `brand`, `ontologia`, `paginas`, `menu`, `saude`, `dados`).
- **Exemplos canônicos:** [`hotelaria/vertical.yaml`](file:///d:/arkhe/arkhe-aegis/aegis/verticals/hotelaria/vertical.yaml) e [`portaria-acesso/vertical.yaml`](file:///d:/arkhe/arkhe-aegis/aegis/verticals/portaria-acesso/vertical.yaml).

---

## 3. Passo a Passo

### Passo 1: Criar Estrutura de Diretórios
```powershell
New-Item -ItemType Directory -Force -Path "aegis/verticals/<nome-do-vertical>/paginas"
New-Item -ItemType Directory -Force -Path "aegis/verticals/<nome-do-vertical>/politicas"
```

### Passo 2: Escrever `vertical.yaml` (evitando as 4 armadilhas reais)

1. **Erro 1 — Usar campos em inglês (`version`, `name`, `invariants`, `crypto_profile`):**
   Use o contrato nativo em português (`id`, `versao`, `titulo`, `ontologia`, etc.).
2. **Erro 2 — `dados:` como mapa YAML:**
   O CLI `aegis.exe` **rejeita** com:
   ```text
   [manifesto.invalido] o manifesto não é YAML válido: dados: invalid type: map, expected a sequence
   ```
   Use sempre **sequência de `{ tipo, chave, propriedades }`**:
   ```yaml
   dados:
     - { tipo: orgao_sisbin,       chave: ORG-ABIN,         propriedades: { sigla: ABIN, categoria: CENTRAL, pode_coletar: true, fonte_orcamento: LOA-ABIN } }
     - { tipo: parametro_politica, chave: POL-HITL-MAX-H,   propriedades: { chave: hitl_max_por_h, valor: 5.00, classificacao_tau: "[POLÍTICA]", aprovador: Conint } }
   ```
3. **Erro 3 — Nomes de `links` duplicados:**
   A validação recusa nomes repetidos porque a cardinalidade é medida pelo nome. Use prefixos claros (`afir_da_`, `afir_do_`, `afir_protegido_`).
4. **Erro 4 — Checagens `@` inexistentes em `saude.exigido`:**
   Use apenas as checagens embutidas implementadas (`"@banco"`, `"@catalogo"`, `"@isolamento"`). Declarar uma checagem `@` não implementada torna o resultado *inconclusivo*, nunca verde.

### Passo 3: Criar `paginas/operacao-ao-vivo.json` (`aegis_pagina::Pagina`)
O formato real usa **`variaveis`** (`object_set` / `agregacao`) e **`blocos`** (`kpi` / `tabela` / `texto`):
```json
{
  "slug": "operacao-ao-vivo",
  "titulo": "Operação ao vivo — Inteligência Soberana",
  "variaveis": [
    { "id": "afirs",       "tipo": "object_set", "objeto": "afir" },
    { "id": "total_afirs", "tipo": "agregacao",  "de": "afirs", "op": "count" }
  ],
  "blocos": [
    { "tipo": "kpi", "rotulo": "AFiRs registrados", "variavel": "total_afirs" },
    { "tipo": "tabela", "objeto": "afir", "colunas": ["codigo", "tipo", "trust_level", "estado_autonomia", "esquema_assinatura"] }
  ]
}
```
Referência real: [`paginas/operacao-ao-vivo.json`](file:///d:/arkhe/arkhe-aegis/aegis/verticals/inteligencia-soberana/paginas/operacao-ao-vivo.json).

### Passo 4: Separar Políticas em `politicas/` (Arquivos Irmãos)
O parser `aegis-vertical` não aceita chaves arbitrárias no `vertical.yaml`. Separe metadados normativos e criptográficos em arquivos irmãos:
- `politicas/invariantes-abin.yaml` — catálogo `I-ABIN-01..33`
- `politicas/autonomia-b02.yaml` — parâmetros `[POLÍTICA]` (`theta_*`, `w_*`, `hitl_max_por_hora`)
- `politicas/retencao-lgpd.yaml` — retenção, supervisão ANPD e *crypto-shredding*
- `politicas/perfil-criptografico.yaml` — `ML-DSA-65`, `COSE_Sign1`, `ECVRF`, `ZKP`

### Passo 5: Ativar a Pilha Criptográfica Pós-Quântica (Opt-in)
No `aegis-verify-core`, toda a pilha portada fica atrás da feature **`sadi-abin-pqc`** (zero impacto no build padrão Ed25519):
```powershell
cargo test --manifest-path "d:\arkhe\arkhe-aegis\Cargo.toml" -p aegis-verify-core --features sadi-abin-pqc --lib
```
Inclui: `pqc::MlDsa65Verifier` (`FIPS 204`), `pqc::cose` (`COSE_Sign1` + CBOR nativo), `pqc::ecvrf` (`RFC 9381`, suite `0x03`) e `pqc::zkp` (Pedersen + Σ).

### Passo 6: Validar via CLI Real
```powershell
cargo +1.98.1 run --manifest-path "d:\arkhe\arkhe-aegis\Cargo.toml" -p aegis -- vertical listar "d:\arkhe\arkhe-aegis\aegis\verticals"
```
Critério de sucesso: o vertical aparece listado com **exit code 0** e as contagens esperadas de `tipo(s)`, `acao(oes)`, `pagina(s)` e `dado(s)`.

---

## 4. Checklist de Validação
- [ ] `vertical.yaml` em português seguindo o schema real (`hotelaria` / `portaria-acesso`)
- [ ] `dados:` como lista de `{ tipo, chave, propriedades }`
- [ ] Todos os `links` com nomes únicos e tipos existentes
- [ ] `saude.exigido` contendo apenas checagens embutidas válidas (`@banco`, `@catalogo`, `@isolamento`)
- [ ] `paginas/operacao-ao-vivo.json` no formato `variaveis` + `blocos`
- [ ] Políticas, invariantes e perfil criptográfico em `politicas/`
- [ ] `aegis.exe vertical listar` retorna **exit 0**
- [ ] Soberania jurídica verificada: execução *self-hosted* / *air-gapped* sob jurisdição nacional (lembrar que data centers locais de provedores americanos continuam sob CLOUD Act)

---

## 5. Próximos Verticais Candidatos
1. **`saude-critica`** — prontuários/triagem com LGPD reforçada e *crypto-shredding*.
2. **`justica-criminal`** — cadeia de custódia com `COSE_Sign1` + `ECVRF` *spot checks*.
3. **`defesa-nacional`** — operações *air-gapped* com `TEE` + `SLSA/in-toto` + `ML-DSA-65`.
4. **`financas-soberanas`** — liquidação e auditoria com `ZKP` sem exposição de PII.

---

## 6. Referências
- [SADI-ABIN-v5-draft.md](file:///d:/arkhe/docs/specs/SADI-ABIN-v5-draft.md)
- [SADI-ABIN-v5-BENCHMARK-REPORT.md](file:///d:/arkhe/docs/reports/SADI-ABIN-v5-BENCHMARK-REPORT.md)
- [SADI-ABIN-v5-TECHNICAL-PAPER.md](file:///d:/arkhe/docs/papers/SADI-ABIN-v5-TECHNICAL-PAPER.md)
- [inteligencia-soberana/vertical.yaml](file:///d:/arkhe/arkhe-aegis/aegis/verticals/inteligencia-soberana/vertical.yaml)
