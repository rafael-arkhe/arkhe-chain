---
name: Arkhe Synthetics
colors:
  surface: '#0f131b'
  surface-dim: '#0f131b'
  surface-bright: '#353941'
  surface-container-lowest: '#0a0e15'
  surface-container-low: '#181c23'
  surface-container: '#1c2027'
  surface-container-high: '#262a32'
  surface-container-highest: '#31353d'
  on-surface: '#dfe2ed'
  on-surface-variant: '#b9cacb'
  inverse-surface: '#dfe2ed'
  inverse-on-surface: '#2d3038'
  outline: '#849495'
  outline-variant: '#3b494b'
  surface-tint: '#00dbe9'
  primary: '#dbfcff'
  on-primary: '#00363a'
  primary-container: '#00f0ff'
  on-primary-container: '#006970'
  inverse-primary: '#006970'
  secondary: '#7bd0ff'
  on-secondary: '#00354a'
  secondary-container: '#00a6e0'
  on-secondary-container: '#00374d'
  tertiary: '#d8ffe7'
  on-tertiary: '#003824'
  tertiary-container: '#65f2b5'
  on-tertiary-container: '#006d4a'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#7df4ff'
  primary-fixed-dim: '#00dbe9'
  on-primary-fixed: '#002022'
  on-primary-fixed-variant: '#004f54'
  secondary-fixed: '#c4e7ff'
  secondary-fixed-dim: '#7bd0ff'
  on-secondary-fixed: '#001e2c'
  on-secondary-fixed-variant: '#004c69'
  tertiary-fixed: '#6ffbbe'
  tertiary-fixed-dim: '#4edea3'
  on-tertiary-fixed: '#002113'
  on-tertiary-fixed-variant: '#005236'
  background: '#0f131b'
  on-background: '#dfe2ed'
  surface-variant: '#31353d'
typography:
  display-lg:
    fontFamily: Space Grotesk
    fontSize: 36px
    fontWeight: '700'
    lineHeight: 44px
    letterSpacing: -0.03em
  display-lg-mobile:
    fontFamily: Space Grotesk
    fontSize: 28px
    fontWeight: '700'
    lineHeight: 34px
    letterSpacing: -0.02em
  headline-lg:
    fontFamily: Space Grotesk
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
    letterSpacing: -0.02em
  headline-md:
    fontFamily: Space Grotesk
    fontSize: 18px
    fontWeight: '600'
    lineHeight: 26px
    letterSpacing: -0.01em
  body-lg:
    fontFamily: Geist
    fontSize: 15px
    fontWeight: '400'
    lineHeight: 22px
  body-md:
    fontFamily: Geist
    fontSize: 13px
    fontWeight: '400'
    lineHeight: 18px
  body-sm:
    fontFamily: Geist
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
  mono-lg:
    fontFamily: JetBrains Mono
    fontSize: 14px
    fontWeight: '500'
    lineHeight: 20px
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 16px
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 11px
    fontWeight: '500'
    lineHeight: 14px
    letterSpacing: 0.04em
  label-caps:
    fontFamily: JetBrains Mono
    fontSize: 10px
    fontWeight: '600'
    lineHeight: 12px
    letterSpacing: 0.08em
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 0.75rem
  gutter-desktop: 1rem
  margin: 1rem
  margin-desktop: 1.5rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1.25rem
  space-xl: 2rem
---

## Marca e Estilo
Este design system estabelece um ambiente operacional de alta integridade e missão crítica projetado para verificação criptográfica, ferramental de métodos formais e pipelines determinísticos de prova. Sua estética fundamenta-se em **Brutalismo Cibernético Técnico combinado com Telemetria de Alta Densidade e Precisão**.

O público-alvo abrange criptógrafos, engenheiros de pesquisa em segurança e arquitetos de verificação formal que interagem com árvores AST complexas, circuitos de restrições de conhecimento zero e provadores automáticos de teoremas. A interface evita adornos decorativos supérfluos, priorizando baixo cansaço visual, hierarquia cirúrgica da informação, reconhecimento determinístico de estados e retorno visual imediato.

As assinaturas visuais incluem superfícies estruturais em vazio escuro, grades divisoras técnicas calibradas de 1px, leituras de telemetria monoespaçadas nítidas, brilhos de estado com luminescência disciplinada e densidade de layout compacta que aproveita o espaço de tela sem desperdício.

## Cores
A arquitetura de cores apoia-se em superfícies escuras táticas de alto contraste, planos de vazio profundo e cores de sinalização luminosas que comunicam estados criptográficos verificados.

### Arquitetura da Paleta
- **Vazios de Obsidiana (Canvas e Fundação):**
  - Canvas base: `#090D14` (base absoluta de baixa luminescência)
  - Superfície Nível 1 (Painéis, Navegação): `#0D1322`
  - Superfície Nível 2 (Cartões, Gavetas Interativas): `#0F172A`
  - Superfície Elevada (Popovers, Modais): `#151E34`
- **Divisores Estruturais e Contornos:**
  - Borda fantasma: `#1E293B`
  - Borda ativa/focada: `#334155`
  - Anel de foco de acento: `rgba(0, 240, 255, 0.45)`
- **Vetores de Sinalização Principais:**
  - **Ciano Terminal / Pulso Elétrico (`#00F0FF`):** Foco interativo primário, nós AST ativos, estados de rastreamento ativos e botões primários.
  - **Azul Subzero (`#38BDF8`):** Componentes interativos secundários, itens sob o cursor, métricas de telemetria e links de metadados.
  - **Esmeralda de Integridade (`#10B981`):** Portões provados formalmente, conjuntos de restrições aprovados, circuitos de conhecimento zero verificados e invariantes atendidos.
  - **Âmbar de Telemetria (`#F59E0B`):** Lemas não resolvidos, tempos limite de solucionador, alertas estruturais e pesos de restrição não otimizados.
  - **Carmesim Fail-Closed (`#EF4444`):** Rejeições de verificação, refutações de prova, restrições de circuito inválidas e violações de integridade.

A cor é estritamente funcional: nenhum brilho ou matiz colorido aparece a menos que indique estado, verificação estrutural ou foco direto do usuário.

## Tipografia
O sistema tipográfico combina a estrutura geométrica fria da **Space Grotesk** para títulos estruturais de seção e cabeçalhos do sistema, a legibilidade densa da **Geist** para documentação e parâmetros operacionais, e a precisão matemática da **JetBrains Mono** para todos os blocos de código, fluxos de telemetria, asserções matemáticas, hashes e estados de portão.

- Todos os hashes, chaves públicas, endereços de memória e restrições de prova são renderizados exclusivamente em `JetBrains Mono` com algarismos tabulares (`tnum`) ativados por padrão.
- Emblemas de estado estrutural e microtelemetria utilizam `label-caps` em maiúsculas para legibilidade otimizada em microescalas.

## Layout e Espaçamento
O modelo de layout emprega uma arquitetura de painéis ultracompacta e de alta eficiência configurada como bancada dividida (*split-workbench*). Utiliza um framework de grade CSS fluida ancorado a intervalos estritos de 4px:

- **Desktop (>=1280px):** Bancada multicoluna com painel explorador em árvore recolhível (260px fixos), pipeline/canvas principal de verificação interativa (fluido, ocupando a largura restante) e barra lateral de inspeção de telemetria sensível ao contexto (320px fixos).
- **Tablet (768px - 1279px):** Visualização em dois painéis com gavetas secundárias de telemetria recolhíveis, inspetor sobreposto e medianizes fixos de 12px.
- **Mobile (<768px):** Modo empilhado em coluna única com alternância de painéis por abas (`Explorer`, `Pipeline`, `Inspector`) e margens externas compactas de 8px.

O empacotamento denso de informações é mantido em todas as visualizações: os espaçamentos priorizam a máxima visibilidade de código e nós em detrimento de grandes áreas vazias.

## Elevação e Profundidade
A elevação neste sistema descarta sombras projetadas difusas e esqueuomórficas. Em vez disso, apoia-se em **Estratificação Tonal com Contornos Nítidos de Baixo Contraste e Retrobrilhos Fotônicos Seletivos**:

- **Marco Zero (Canvas):** Superfície de fundo pura `#090D14`.
- **Nível 1 (Painéis Base e Visualizadores de Código):** `#0D1322` delimitado por `1px solid #1E293B`.
- **Nível 2 (Cartões, Portões e Nós):** `#0F172A` com borda de 1px `#334155`.
- **Elevação de Acento de Nó Ativo:** Quando um portão de verificação, nó de pipeline ou bloco de telemetria recebe foco ativo, sua borda muda para `#00F0FF` com contorno fotônico linear bem contido: `0 0 12px rgba(0, 240, 255, 0.25)`.
- **Sobreposições Flutuantes e Menus Contextuais:** Posicionados em `#151E34` com borda de 1px `#38BDF8` (40% de transparência) e sombra direcional profunda: `0 8px 24px -4px rgba(0, 0, 0, 0.8)`.

## Formas
Um nível restrito de arredondamento `1` (Suave: `0.25rem` / 4px padrão) impõe um perfil usinado e técnico em todo o ambiente de trabalho.

- **Painéis, Janelas e Cartões:** Raio de 4px (`0.25rem`) para preservar o alinhamento arquitetural estrito.
- **Emblemas Interativos e Etiquetas de Estado:** Raio de 2px a 4px para aparência técnica de etiqueta de hardware (evitando cápsulas orgânicas suaves).
- **Destaques de Código e Variáveis Inline:** Raio de 2px.
- **Conectores de Portão de Pipeline:** Terminais quadrados ou chanfrados para preservar o aspecto mecânico.

## Componentes

### 1. Botões
- **Ação Cibernética Primária:** Fundo `#00F0FF`, texto `#090D14` (monoespaçado seminegrito), raio de borda de 4px. No hover: fundo `#38BDF8`, brilho sutil `0 0 8px rgba(0,240,255,0.4)`.
- **Ação Fantasma Secundária:** Fundo transparente, `1px solid #334155`, texto `#F8FAFC`. No hover: cor da borda `#38BDF8`, fundo `rgba(56, 189, 248, 0.08)`.
- **Ação Destrutiva Fail-Closed:** Fundo `rgba(239, 68, 68, 0.1)`, `1px solid #EF4444`, texto `#EF4444`.

### 2. Emblemas de Estado em Cápsula
- Componentes inline compactos formatados com `label-caps`.
- **Verificado:** Fundo `rgba(16, 185, 129, 0.12)`, borda `1px solid rgba(16, 185, 129, 0.3)`, texto `#10B981`, ponto de pulso inicial sólido em `#10B981`.
- **Alerta / Lema:** Fundo `rgba(245, 158, 11, 0.12)`, borda `1px solid rgba(245, 158, 11, 0.3)`, texto `#F59E0B`.
- **Rejeitado / Inválido:** Fundo `rgba(239, 68, 68, 0.12)`, borda `1px solid rgba(239, 68, 68, 0.3)`, texto `#EF4444`.

### 3. Visualizador de Pipeline de Portões de Verificação
- Sequência horizontal de nós encadeados.
- **Estrutura do Nó:** Cartão retangular de 4px contendo título do portão (`Space Grotesk`), duração da prova em ms (`JetBrains Mono`) e ícone de aprovação/falha.
- **Trilhas Conectoras:** Linhas de 2px em `#1E293B` quando pendentes, trilha luminosa animada `#00F0FF` durante a execução e `#10B981` sólido quando verificadas.

### 4. Abas Interativas e Navegação
- Abas planas e industriais com borda inferior em `#1E293B`.
- A aba ativa apresenta sublinhado de `#00F0FF` com altura de 2px e cor de texto `#00F0FF`, enquanto as abas inativas permanecem em `#94A3B8`.

### 5. Explorador de Código e Árvore
- Árvore hierárquica vertical de arquivos e invariantes.
- Guias de indentação: linha fina contínua de 1px `#1E293B`.
- O nó de arquivo/símbolo ativo exibe um entalhe sutil de borda esquerda em `#00F0FF` (largura de 2px) e fundo `rgba(0, 240, 255, 0.06)`.

### 6. Entradas e Campos de Telemetria
- Campos de entrada escuros: fundo `#090D14`, borda `#1E293B`, texto `#F8FAFC` em `JetBrains Mono`.
- Estado de foco ativo: borda `#00F0FF` com anel `box-shadow` imediato `0 0 0 1px #00F0FF`.
- Rótulos integrados de telemetria fixados no canto superior direito ou superior esquerdo usando `label-caps` em `#64748B`.