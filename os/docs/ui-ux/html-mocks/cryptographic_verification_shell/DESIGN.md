---
name: Cryptographic Verification Shell
colors:
  surface: '#10141a'
  surface-dim: '#10141a'
  surface-bright: '#353940'
  surface-container-lowest: '#0a0e14'
  surface-container-low: '#181c22'
  surface-container: '#1c2026'
  surface-container-high: '#262a31'
  surface-container-highest: '#31353c'
  on-surface: '#dfe2eb'
  on-surface-variant: '#c0c7d1'
  inverse-surface: '#dfe2eb'
  inverse-on-surface: '#2d3137'
  outline: '#8a919b'
  outline-variant: '#404750'
  surface-tint: '#96ccff'
  primary: '#b5d9ff'
  on-primary: '#003353'
  primary-container: '#79c0ff'
  on-primary-container: '#004e7b'
  inverse-primary: '#00639a'
  secondary: '#a2c9ff'
  on-secondary: '#00315c'
  secondary-container: '#0071c7'
  on-secondary-container: '#f0f4ff'
  tertiary: '#e1cdff'
  on-tertiary: '#41008b'
  tertiary-container: '#caabff'
  on-tertiary-container: '#5e26ae'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#cee5ff'
  primary-fixed-dim: '#96ccff'
  on-primary-fixed: '#001d32'
  on-primary-fixed-variant: '#004a76'
  secondary-fixed: '#d3e4ff'
  secondary-fixed-dim: '#a2c9ff'
  on-secondary-fixed: '#001c38'
  on-secondary-fixed-variant: '#004882'
  tertiary-fixed: '#ecdcff'
  tertiary-fixed-dim: '#d5bbff'
  on-tertiary-fixed: '#270058'
  on-tertiary-fixed-variant: '#5a21ab'
  background: '#10141a'
  on-background: '#dfe2eb'
  surface-variant: '#31353c'
typography:
  headline-lg:
    fontFamily: Inter
    fontSize: 2rem
    fontWeight: '600'
    lineHeight: 2.5rem
    letterSpacing: -0.02em
  headline-lg-mobile:
    fontFamily: Inter
    fontSize: 1.5rem
    fontWeight: '600'
    lineHeight: 2rem
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Inter
    fontSize: 1.25rem
    fontWeight: '600'
    lineHeight: 1.75rem
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Inter
    fontSize: 1rem
    fontWeight: '600'
    lineHeight: 1.5rem
    letterSpacing: '0'
  body-lg:
    fontFamily: Inter
    fontSize: 0.9375rem
    fontWeight: '400'
    lineHeight: 1.5rem
  body-md:
    fontFamily: Inter
    fontSize: 0.875rem
    fontWeight: '400'
    lineHeight: 1.375rem
  body-sm:
    fontFamily: Inter
    fontSize: 0.8125rem
    fontWeight: '400'
    lineHeight: 1.25rem
  mono-lg:
    fontFamily: JetBrains Mono
    fontSize: 0.875rem
    fontWeight: '500'
    lineHeight: 1.25rem
    letterSpacing: -0.01em
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 0.8125rem
    fontWeight: '400'
    lineHeight: 1.125rem
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 0.75rem
    fontWeight: '400'
    lineHeight: 1rem
  label-md:
    fontFamily: JetBrains Mono
    fontSize: 0.6875rem
    fontWeight: '600'
    lineHeight: 0.875rem
    letterSpacing: 0.06em
  label-sm:
    fontFamily: JetBrains Mono
    fontSize: 0.625rem
    fontWeight: '500'
    lineHeight: 0.75rem
    letterSpacing: 0.08em
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 1rem
  gutter-mobile: 0.5rem
  margin: 1.5rem
  margin-mobile: 0.75rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1rem
  space-xl: 1.5rem
---

## Marca e Estilo
O sistema de design incorpora um ethos intransigente e *fail-closed*. Projetado para arquitetos de segurança, engenheiros de verificação e supervisores de agentes autônomos, a interface opera sob a premissa "evidência em primeiro lugar": cada asserção, transição de estado e payload criptográfico deve ser deterministicamente visível e auditável.

O estilo visual combina a utilidade focada do GitHub Dark Mode com a densidade cirúrgica de interfaces de terminal de alta precisão (TUIs). Ele rejeita esqueuomorfismo, brilhos ambientais, gradientes decorativos e iluminação atmosférica. Em vez disso, apoia-se estritamente em enquadramento estrutural funcional de 1px, precisão monoespaçada e sinalização de estado distinta. A estética é austera, deliberada e matematicamente disciplinada — transmitindo integridade operacional absoluta e retorno de sistema de baixa latência.

## Cores
A arquitetura de cores impõe um tema escuro de alto contraste projetado para evitar fadiga visual, priorizando a leitura rápida e livre de erros dos resultados de verificação.

### Paleta Funcional
- **Base do Canvas (`#0A0A1A`):** O substrato fundamental que representa o ambiente de execução seguro do núcleo.
- **Painéis de Superfície (`#0D1117`):** Contêineres estruturais elevados, logs de auditoria e superfícies de componentes.
- **Borda Sutil (`#1C2128`):** Delimitador estrutural de linha de base que fornece separação de 1px entre regiões de interface não colidentes.
- **Borda Ativa (`#30363D`):** Aplicada a painéis ativos, nós interativos em foco e acionadores em estado de hover.
- **Texto Primário (`#E6EDF3`):** Primeiro plano de alta legibilidade para rótulos críticos, cabeçalhos e valores.
- **Texto Secundário (`#8B949E`):** Rótulos atenuados, chaves de propriedade e descrições contextuais.
- **Texto Atenuado / Terciário (`#484F58`):** Ações desabilitadas, metadados estruturais, timestamps e delimitadores entre colchetes.

### Tokens de Status Criptográfico e Destaque
- **Verificado / Sucesso (`#3FB950`):** Validade determinística de assinatura, provas de conhecimento zero correspondentes e artefatos autenticados.
- **Parcial / Aviso (`#D29922`):** Efeitos colaterais não verificados, atrasos de atestação não críticos ou bloqueios de estado defasados.
- **Falhou / Perigo (`#F85149`):** Divergência de hash, mutação não autorizada de modelo ou desligamento imediato *fail-closed*.
- **Pendente / Informação (`#58A6FF`):** Consenso em andamento, jobs de verificação em pipeline ou telemetria não terminal.
- **Bloqueado (`#A371F7`):** Agentes em quarentena, caminhos de execução interrompidos e negação criptográfica de acesso.
- **Destaque (`#79C0FF`):** Anéis de foco, realces interativos e caminhos de comando de terminal.

## Tipografia
O sistema impõe um protocolo de duas famílias tipográficas:
1. **Inter:** Usada exclusivamente para estrutura de alto nível, títulos de painéis, documentação redigida por humanos e controles administrativos. Fornece uma estrutura neutra e sem distrações sobre os dados.
2. **JetBrains Mono:** A voz principal da interface para contextos técnicos e de verificação. Aplicada a hashes criptográficos, raízes Merkle, números de sequência, Identificadores de Conteúdo (CIDs), argumentos de runtime e selos de status.

Toda tipografia de rótulo adota numerais tabulares por padrão (`font-variant-numeric: tabular-nums`) para evitar deslocamento de layout durante fluxos de dados de alta frequência. Cadeias criptográficas que excedam os limites do painel devem ser truncadas no meio (por exemplo, `0x71a2…e4b1`) em vez de quebrar arbitrariamente.

## Layout e Espaçamento
O layout opera em uma grade estrutural compacta de 4px, otimizada para densidade informacional e observação multipainel.

### Grade e Densidade
- **Desktop (≥ 1280px):** Arquitetura dividida em múltiplos painéis com trilho fixo do inspetor de verificação (360px), barra lateral recolhível da árvore de processos (240px) e área fluida de telemetria ocupando a largura restante.
- **Tablet (768px – 1279px):** O inspetor transita para uma gaveta inferior ou painel em abas; métricas secundárias recolhem-se em abas secundárias.
- **Mobile (< 768px):** Layout empilhado em coluna única com barra superior de status persistente indicando o estado global de integridade.

Os contêineres de layout preservam a densidade visual minimizando o preenchimento interno: painéis usam `space-md` ou `space-lg`, enquanto tabelas de dados e buffers brutos de fluxo utilizam incrementos verticais reduzidos de `space-xs` e `space-sm` para maximizar a evidência visível por viewport.

## Elevação e Profundidade
A profundidade neste sistema de design é alcançada estritamente por camadas tonais e bordas nítidas. Sombras são ausentes por padrão; sombras projetadas sem desfoque e efeitos de brilho são proibidos para garantir legibilidade de terminal e zero ruído visual.

### Hierarquia de Camadas
- **Nível 0 (Base do Canvas):** `#0A0A1A` — O plano de fundo fundamental de toda a viewport.
- **Nível 1 (Painéis e Tabelas):** `#0D1117` — Envolvido em um perímetro sólido de 1px `#1C2128`.
- **Nível 2 (Inspeções Ativas / Modais):** `#161B22` — Envolvido em 1px `#30363D` com borda interna opcional de 1px (`#30363D`) para foco.
- **Foco e Seleção:** Elementos ativos usam contorno de 1px ou transição de borda para `#79C0FF` ou para a cor de status correspondente (`#3FB950`, `#F85149`), mantendo nitidez geométrica absoluta sem desfoque.

## Formas
Para se alinhar a instrumentos de alta precisão e ambientes de linha de comando, a geometria das formas é mantida quase plana.
- Os elementos empregam um raio de canto estrito de `0.25rem` (4px) para cartões primários, botões e campos de entrada.
- Microelementos como chips criptográficos, tags e blocos chave-valor em linha utilizam um raio compacto de `0.125rem` (2px).
- Notificações do sistema, marcadores de verificação e nós circulares não usam arredondamento completo em pílula; permanecem quadrados ou levemente suavizados (`rounded-sm`) para reforçar uma estética rígida e mecânica.

## Componentes

### Botões e Controles Interativos
- **Primário:** Fundo `#1F6FEB`, texto `#FFFFFF`, borda 1px sólida transparente. Ativo: `#388BFD`. Foco: contorno 1px `#79C0FF` com deslocamento de 2px.
- **Secundário / Fantasma:** Fundo `#0D1117`, texto `#C9D1D9`, borda 1px sólida `#30363D`. Hover: fundo `#161B22`, borda `#8B949E`.
- **Destrutivo / Fail-Closed:** Fundo `#210E14`, texto `#F85149`, borda 1px sólida `#F85149`. Aciona invalidação imediata do estado criptográfico.
- Dimensionamento: Altura padrão de 28px para microações e 32px para ações primárias. Tipografia definida como `mono-sm` ou `body-sm`.

### Chips e Selos de Status
- Construídos exclusivamente com `JetBrains Mono` em `label-md` ou `label-sm`.
- Representação capitalizada ou em maiúsculas com glifos determinísticos iniciais (por exemplo, `[✓] VERIFICADO`, `[!] FALHOU`, `[~] PENDENTE`).
- **Chip de Sucesso:** Borda 1px sólida `#238636`, fundo `rgba(46, 160, 67, 0.15)`, texto `#3FB950`.
- **Chip de Falha:** Borda 1px sólida `#DA3633`, fundo `rgba(248, 81, 73, 0.15)`, texto `#F85149`.
- **Chip de CID / Hash:** Borda 1px sólida `#30363D`, fundo `#161B22`, texto `#8B949E`. Inclui acionador em linha de cópia de hash com um clique.

### Tabelas de Dados e Fluxos de Log
- Linhas compactas com altura máxima de 32px. Linhas alternadas dependem de estados sutis de hover (`#161B22`) em vez de listras zebradas.
- Divisores explícitos de coluna usando 1px sólido `#1C2128`.
- Alinhamento de células: números monoespaçados e hashes alinhados à direita; identificadores de entidade e timestamps alinhados à esquerda.

### Campos de Entrada e Consoles de Terminal
- Fundo `#0A0A1A`, borda 1px sólida `#30363D`, texto `#E6EDF3`.
- Texto de espaço reservado em `#484F58` com indicador de prompt `> ` prefixado.
- Estado em foco: a borda muda imediatamente para `#79C0FF` sem sombras ambientais brilhantes.

### Cartões e Contêineres de Evidência
- Superfície `#0D1117`, envolvido em perímetro sólido de 1px `#1C2128`.
- Cabeçalho estruturado contendo rótulo em maiúsculas (`label-md`), indicador de manifesto de hash e ponto indicador de estado.
- Conteúdo separado por linha horizontal de 1px (`#1C2128`).

### Componente Especializado: Bloco de Atestação Criptográfica
- Bloco inspetor dedicado para renderização de provas de conhecimento zero e assinaturas digitais.
- Borda lateral esquerda de destaque (2px) indicando o estado do sistema: `#3FB950` para provado criptograficamente, `#F85149` para assinatura inválida.
- Detalhamento monoespaçado de chave pública, algoritmo (`Ed25519` / `ECDSA`), altura do bloco e timestamp.