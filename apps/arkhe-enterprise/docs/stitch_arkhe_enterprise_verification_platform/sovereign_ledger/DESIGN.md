---
name: Sovereign Ledger
colors:
  surface: '#0f131c'
  surface-dim: '#0f131c'
  surface-bright: '#353942'
  surface-container-lowest: '#0a0e16'
  surface-container-low: '#181c24'
  surface-container: '#1c2028'
  surface-container-high: '#262a33'
  surface-container-highest: '#31353e'
  on-surface: '#dfe2ee'
  on-surface-variant: '#bcc9cd'
  inverse-surface: '#dfe2ee'
  inverse-on-surface: '#2c3039'
  outline: '#869397'
  outline-variant: '#3d494c'
  surface-tint: '#4cd7f6'
  primary: '#4cd7f6'
  on-primary: '#003640'
  primary-container: '#06b6d4'
  on-primary-container: '#00424f'
  inverse-primary: '#00687a'
  secondary: '#b4c5ff'
  on-secondary: '#002a78'
  secondary-container: '#0053db'
  on-secondary-container: '#cdd7ff'
  tertiary: '#4edea3'
  on-tertiary: '#003824'
  tertiary-container: '#1bbd85'
  on-tertiary-container: '#00452e'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#acedff'
  primary-fixed-dim: '#4cd7f6'
  on-primary-fixed: '#001f26'
  on-primary-fixed-variant: '#004e5c'
  secondary-fixed: '#dbe1ff'
  secondary-fixed-dim: '#b4c5ff'
  on-secondary-fixed: '#00174b'
  on-secondary-fixed-variant: '#003ea8'
  tertiary-fixed: '#6ffbbe'
  tertiary-fixed-dim: '#4edea3'
  on-tertiary-fixed: '#002113'
  on-tertiary-fixed-variant: '#005236'
  background: '#0f131c'
  on-background: '#dfe2ee'
  surface-variant: '#31353e'
typography:
  display-lg:
    fontFamily: Inter
    fontSize: 32px
    fontWeight: '600'
    lineHeight: 40px
    letterSpacing: -0.02em
  display-lg-mobile:
    fontFamily: Inter
    fontSize: 26px
    fontWeight: '600'
    lineHeight: 34px
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Inter
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
    letterSpacing: -0.015em
  headline-sm:
    fontFamily: Inter
    fontSize: 18px
    fontWeight: '600'
    lineHeight: 26px
    letterSpacing: -0.01em
  body-lg:
    fontFamily: Inter
    fontSize: 16px
    fontWeight: '400'
    lineHeight: 24px
    letterSpacing: -0.005em
  body-md:
    fontFamily: Inter
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 20px
  body-sm:
    fontFamily: Inter
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
  mono-lg:
    fontFamily: JetBrains Mono
    fontSize: 14px
    fontWeight: '500'
    lineHeight: 20px
    letterSpacing: -0.02em
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
    letterSpacing: -0.01em
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '400'
    lineHeight: 14px
    letterSpacing: 0em
  label-badge:
    fontFamily: JetBrains Mono
    fontSize: 10px
    fontWeight: '600'
    lineHeight: 12px
    letterSpacing: 0.05em
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 1rem
  gutter-mobile: 0.75rem
  margin: 2rem
  margin-mobile: 1rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 1rem
  space-lg: 1.5rem
  space-xl: 2rem
---

## Marca e Estilo

Este design system oferece uma linguagem visual institucional de alta garantia, concebida especificamente para infraestrutura criptográfica soberana de missão crítica, conformidade regulatória e âncoras distribuídas de confiança (RBB, ICP-Brasil, Hardware Security Modules e logs de transparência Rekor).

A marca é voltada para executivos C-level corporativos, responsáveis por conformidade, auditores de segurança e engenheiros de sistemas criptográficos. A atmosfera visual transmite integridade técnica rigorosa, finalidade criptográfica e validade jurídica soberana. Ela rejeita convenções lúdicas de aplicativos de consumo em favor de uma estética matemática exata e de alta densidade: ambientes em obsidiana fria, delimitadores cirúrgicos de 1px, telemetria criptográfica clara e indicadores de estado distintos que sinalizam prova matemática em vez de suposições otimistas.

A estética funde **Minimalismo Técnico Moderno** e **Console Criptográfico**:
- Superfícies em obsidiana com profundidade em camadas para reduzir a fadiga visual durante operações contínuas de auditoria.
- Microbordas ultraprecisas de 1px para manter a densidade estrutural da grade sem ruído visual.
- Destaques tipográficos monoespaçados para artefatos criptográficos (hashes, impressões digitais de chaves públicas, assinaturas de resumo e raízes Merkle).
- Indicadores cromáticos nítidos vinculados estritamente aos estados regulatórios e de verificação: finalidade ancorada, lemas matemáticos, consenso pendente e alertas de conformidade.

## Cores

A paleta é projetada em torno de substratos criptográficos escuros, contrastando fundos neutros clínicos com destaques funcionais iluminados:

- **Superfície e Canvas:**
  - `canvas-default`: `#0B0F17` (Obsidiana Profunda) serve como canvas principal.
  - `surface-base`: `#111827` (Ardósia Profunda) para navegação estrutural, barras laterais e painéis.
  - `surface-elevated`: `#161F30` para cartões, manifestos de verificação e diálogos.
  - `surface-overlay`: `#1E293B` para estados de foco/hover e gavetas ativas de inspeção.
  - `border-subtle`: `#1F2937` (microbordas padrão de 1px).
  - `border-prominent`: `#374151` (contêineres ativos ou destacados).

- **Destaques Criptográficos e Institucionais:**
  - `primary` (`#06B6D4` / `#0891B2`): Ciano Criptográfico. Indica telemetria, provas criptográficas, consultas criptográficas e transições de estado de chaves.
  - `secondary` (`#2563EB`): Cobalto Soberano. Ancora autoridade institucional, controles executivos, seletores de setor raiz e contextos de identidade soberana.
  - `tertiary` / `integrity` (`#10B981`): Esmeralda de Auditoria. Usado exclusivamente para estados verificados, recibos Merkle imutáveis, certificados ICP-Brasil válidos e integridade ativa de HSM.
  - `warning` (`#F59E0B`): Âmbar Regulatório. Destaca reconciliações pendentes, estados de conjectura, avisos de desvio temporal e obrigações legais de revisão (sinalizadores BACEN / LGPD).
  - `danger` (`#EF4444`): Invalidação de prova, colisões de hash, revogação de assinatura ou alertas de airgap de HSM.
  - `neutral-text-primary`: `#F9FAFB` para leituras de dados de alto contraste e alta legibilidade.
  - `neutral-text-secondary`: `#94A3B8` para metadados, rótulos e contexto secundário.
  - `neutral-text-muted`: `#64748B` para estados desabilitados e carimbos de data/hora passivos.

## Tipografia

A tipografia combina a neutralidade institucional da fonte **Inter** com a precisão técnica rigorosa da **JetBrains Mono**.

- **Inter** conduz a estrutura narrativa, métricas de painéis executivos, títulos de seção e entradas de usuário. Suas proporções geométricas neutras mantêm o equilíbrio em visualizações densas em dados.
- **JetBrains Mono** rege todo o material criptográfico: resumos SHA-256, recibos de transação, números de bloco RBB, identificadores de chave pública, índices de log Rekor, tamanhos de payload e selos de estado de verificação (`ANCHORED`, `VERIFIED`, `CONJECTURE`).
- **Regra de Exibição de Artefatos Criptográficos:** Nunca truncar hashes brutos de forma imprevisível. Valores de hash devem usar `mono-md` ou `mono-sm` acompanhados de truncamento com reticências centrais (por exemplo, `0x7a4e…b91f`) e microações completas para copiar e inspecionar.

## Layout e Espaçamento

O layout opera sobre uma **Grade Fixa com Colunas Internas Fluidas**, configurada para ambientes de auditoria multimonitor e painéis operacionais de alta densidade.

- **Desktop (1280px+):** Layout de 12 colunas com barra lateral utilitária fixa de 240px, `margin: 2rem` e `gutter: 1rem`. O conteúdo centraliza dentro de um limite máximo de `1600px` em monitores ultrawide para preservar a leitura visual rápida.
- **Tablet (768px - 1279px):** Layout de 8 colunas com barra lateral de navegação recolhível, `margin: 1.5rem` e `gutter: 1rem`.
- **Mobile (< 768px):** Layout de 4 colunas, `margin: 1rem`, `gutter: 0.75rem`. Manifestos complexos de auditoria reorganizam-se de tabelas multiatributo para cartões lineares de verificação.

O ritmo vertical segue estritamente a escala `space-*`. Visualizações de telemetria de alta frequência utilizam espaçamentos `space-xs` (4px) e `space-sm` (8px) para otimizar a densidade visual sem aglomerar pontos de dados. Contêineres de seção empregam de `space-lg` (24px) a `space-xl` (32px).

## Elevação e Profundidade

A hierarquia visual utiliza uma **Arquitetura de Camadas Tonais e Microbordas** em vez de sombras projetadas difusas e pesadas. Isso preserva a clareza sobre superfícies escuras:

- **Nível 0 (Base Raiz):** `#0B0F17`. Plano de fundo mais profundo, plano e sem iluminação.
- **Nível 1 (Módulo de Superfície):** `#111827` enquadrado por borda de 1px em `#1F2937`. Usado em cartões principais de painel, contêineres de feed do ledger e envoltórios tabulares.
- **Nível 2 (Inspeção Elevada):** `#161F30` enquadrado por 1px em `#374151`. Usado em gavetas ativas, diálogos modais e painéis expandidos de inspeção de transações.
- **Nível 3 (Brilho de Estado / Contexto de Foco):** Halos controlados de luz ambiente de `0px 0px 12px` tingindo o respectivo canal semântico:
  - Halo ciano de prova: `rgba(6, 182, 212, 0.15)`
  - Brilho esmeralda de validação: `rgba(16, 185, 129, 0.15)`
  - Aura âmbar de pendência: `rgba(245, 158, 11, 0.15)`
- **Regra de Transparência em Vidro:** Restringir `backdrop-blur` exclusivamente às barras superiores persistentes de cabeçalho e faixas contextuais de HUD usando `rgba(11, 15, 23, 0.85)` com `backdrop-filter: blur(8px)`.

## Formas

O design adota geometria **Suave (Nível 1)**, empregando cantos precisos de 4px (`0.25rem`) para controles básicos e cantos de 8px (`0.5rem`) para contêineres estruturais.

Esse arredondamento contido transmite estabilidade arquitetônica, rigor técnico e precisão de terminal, evitando deliberadamente a informalidade de interfaces em formato de pílula ou arredondamento excessivo. Geometrias circulares ou em pílula são reservadas exclusivamente a indicadores de garantia de conformidade e microselos de estado para maximizar a distinção em relação aos cartões estruturais.

## Componentes

### 1. Navegação de Cabeçalho e Seletores de Contexto
- **Seletor de Setor e Persona:** Ancorado na barra superior, com menu suspenso duplo segmentado e borda de 1px `#1F2937`. Acomoda contexto organizacional (por exemplo, `Serviços Financeiros / BACEN Tier 1`) e persona operacional (por exemplo, `Auditor-Geral`, `Operador de Segurança`, `Diretor de Conformidade`). A seleção ativa exibe uma borda esquerda sutil em `#2563EB`.
- **Selos de Garantia de Conformidade:** Cápsulas institucionais compactas posicionadas no canto superior direito:
  - `ICP-Brasil`: Borda cobalto, preenchimento `#161F30`, rótulo monoespaçado acompanhado de um glifo autêntico de escudo criptográfico.
  - `BACEN`: Indicador de verificação de conformidade em tom âmbar.
  - `LGPD`: Indicador esmeralda de garantia de privacidade de dados.

### 2. Selos de Estado e Prova (Etiquetas de Verificação)
Os selos utilizam tipografia `label-badge` em caixa alta, com espaçamento entre letras de `0.05em` e preenchimento interno de alta densidade (`2px 6px`):
- `LEMMA`: Borda ciano (`#0891B2`), fundo `rgba(6, 182, 212, 0.10)`, texto `#06B6D4`. Indica afirmação criptográfica formal.
- `CONJECTURE`: Borda índigo (`#4F46E5`), fundo `rgba(79, 70, 229, 0.10)`, texto `#818CF8`. Indica computação ainda não verificada.
- `PENDING`: Borda âmbar (`#D97706`), fundo `rgba(245, 158, 11, 0.10)`, texto `#F59E0B`. Indica espera por inclusão na RBB ou na fila de HSM.
- `ANCHORED`: Borda cobalto (`#2563EB`), fundo `rgba(37, 99, 235, 0.12)`, texto `#60A5FA`. Indica prova fixada em bloco RBB ou índice Rekor.
- `VERIFIED`: Borda esmeralda (`#059669`), fundo `rgba(16, 185, 129, 0.12)`, texto `#34D399`. Indica validação criptográfica completa em todas as âncoras.

### 3. Botões e Âncoras de Ação
- **Ação Soberana Primária:** Fundo sólido `#06B6D4`, texto `#0B0F17` em Inter peso médio, com transição para `#22D3EE` no hover. Usado em execuções finais de verificação, invocações de assinatura de chave e consolidações no ledger.
- **Ação Institucional Secundária:** Superfície `#111827`, borda de 1px `#374151`, texto `#F9FAFB`. A borda muda para `#06B6D4` no hover.
- **Ação Destrutiva:** Borda de 1px `#EF4444`, fundo `rgba(239, 68, 68, 0.10)`, texto `#FCA5A5`. Usado para revogação de chave raiz ou abertura de contestação no ledger.

### 4. Campos de Entrada e Controles de Parâmetros Criptográficos
- Fundo `#0B0F17`, borda de 1px `#1F2937`, texto `#F9FAFB`.
- O estado de foco aciona mudança imediata da cor da borda para `#06B6D4` acompanhada de anel ciano ambiente (`0 0 0 1px #06B6D4`).
- Entradas monoespaçadas (para hashes, chaves públicas e raízes de árvore Merkle) incluem validação instantânea embutida e botões dedicados de cópia em um clique.

### 5. Cartões e Contêineres de Manifesto do Ledger
- Construídos sobre superfície `#111827` com bordas de 1px `#1F2937` e raio de borda de 8px.
- Os cartões possuem cabeçalho estrutural de metadados separado por linha fina interna de 1px, exibindo carimbo de data/hora da prova, número de sequência do ledger e selo de estado verificado.
- Cartões interativos apresentam realce de borda de 1px para `#374151` e tonalidade elevada `#161F30` no hover.

### 6. Linha do Tempo de Verificação e Visualizadores de Árvore Merkle
- Nós de pipeline verticais ou horizontais renderizados com linhas conectoras de 2px em `#1F2937` (não verificado) ou `#10B981` (ancorado).
- Os nós contêm microindicadores refletindo o estado em tempo real: geração de assinatura em HSM -> âncora de consenso RBB -> registro em log de transparência Rekor.