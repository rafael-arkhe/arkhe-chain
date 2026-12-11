# Declarações, Correções e Decisões

Data: 21 de outubro de 2026. Idioma: Português (BR).

Este registro reconcilia os dois anexos. Não se trata de uma tradução linha a linha nem de um endosso de sua pesquisa anterior. Rascunhos repetidos de código são insumos históricos; o código-fonte atual e os perfis revisados têm precedência para afirmações sobre implementação.

## 1. Disposição de declarações

| Declaração ou implicação de origem | Disposição | Redação consolidada / consequência |
| --- | --- | --- |
| CDK Besu fornece uma cadeia institucional privada conectada à Agglayer | Suportado no nível de implantação documentado | Fixar o caminho real de implantação e os componentes antes da implementação. [R1, R2] |
| Provas pessimistas verificam toda a execução interna da cadeia | Rejeitado | Proteção contábil de ponte e validade de execução são propriedades distintas. [R2] |
| Provas pessimistas eliminam todos os comitês ou confiança em signatários | Rejeitado como declaração genérica | O runbook revisado usa `AggchainECDSAMultisig`; enumerar as premissas de signatários/consenso selecionadas. [R2] |
| Validadores permissionados não possuem identidade criptográfica | Rejeitado | QBFT usa assinaturas de validadores; identidade organizacional e identidade medida de carga de trabalho exigem vínculos adicionais. [R3] |
| Um TEE prova que um validador é honesto e que toda computação está correta | Rejeitado | Declarar as medições verificadas, frescor, vínculo carga de trabalho/chave, premissas de imposição e confiança residual. |
| Um JWT NRAS decodificado é suficiente | Rejeitado | A verificação exige cadeia de declarações autenticada, política aprovada, frescor e verificações de plataforma relevantes. [R4, R5] |
| Definir `ppcie_mode=true` para toda GPU | Rejeitado | Selecionar uma plataforma/perfil suportado; não inventar um esquema universal de declarações. [R4] |
| Atestação periódica é prova contínua | Rejeitado | Definir intervalos de amostragem/lease e respostas aplicáveis; não reivindicar prova ininterrupta de execução. |
| `arkhe-compute-attestation` já é uma capacidade de produção | Não estabelecido | O workspace pai inspecionado possui um wrapper parcial; a qualificação nativa em hardware permanece pendente. [L4] |
| Assinatura WER mais MMR prova a veracidade da execução | Rejeitado | Uma assinatura autentica o signatário e os bytes; inclusão prova pertencimento sob um checkpoint. Veracidade exige observações confiáveis adicionais ou provas de computação. |
| Um digest de checkpoint é uma prova de estado Ethereum | Rejeitado | O registro existente ancora um compromisso; ele não transforma uma MMR em uma prova MPT Ethereum. [L3] |
| Um gate off-chain pode impedir toda transação Besu | Rejeitado | Delimitar a ação protegida e tornar a fronteira de efeito inevitável. Verificações apenas no gateway podem ser contornadas. |
| Um conflito de idempotência prova equivocação punível do provedor | Rejeitado | Exigir declarações autenticadas incompatíveis sob uma regra definida de slot/época e adjudicação. |
| O journal atual do AGI sobrevive a quedas | Rejeitado | O estado de runtime está em memória; a migração fornecida não é um adaptador durável em execução. [L1, L2] |
| Perfis do Arkhe pai e do AGI são intercambiáveis | Rejeitado | Separar identificadores de perfil, codificações, raízes, políticas e semântica de migração. [L1, L5] |
| A implementação atual de MMR atinge geração logarítmica de raiz/prova | Rejeitado para a implementação AGI inspecionada | Sua reconstrução documentada de raiz/prova é O(n). Medir separadamente um armazenamento otimizado. [L5] |
| A saída de atividade do Jules estabelece testes verificados de forma independente | Rejeitado | Capturar artefatos e executar verificações independentes controladas pelo host; não inferir relatório de testes a partir da conclusão de sessão. [R6, L1] |
| Certificação SOC/ISO fornece atestação de VM por execução | Rejeitado | Certificação de processo não é evidência de hardware vinculada à carga de trabalho. Nenhuma capacidade desse tipo é assumida. |
| Alterações de documentação ou dependências são inerentemente seguras para autoaceitação | Rejeitado | Usar política verificada e delimitada; não expandir por analogia a regra restrita existente para documentação. |
| `THEOREM` significa pronto para produção | Rejeitado | Status de teste é escrituração delimitada; evidências locais/CI/hardware/operacionais devem permanecer distintas. [L2] |
| Produzir uma release assinada significa SLSA L3 | Rejeitado | Avaliar explicitamente os requisitos da trilha aplicável e as propriedades do builder. [R7] |
| Verificação de GPU, edição autônoma e motor nativo DeepInfer estão concluídos | Não estabelecido | Contratos existentes e resultados simulados não qualificam operação nativa ou não supervisionada. [L2] |
| Percentuais de mercado, pontuações de benchmark, multas e previsões de receita estabelecem demanda ou conformidade | Não verificado e excluído | Não utilizar como requisitos, fatos comerciais ou evidência de qualificação sem verificação em fonte primária e revisão contextual. |
| Compartilhamento de 10% da receita com divisão 8%/2% é a licença adotada pelo Arkhe | Não adotado | Tratar como proposta comercial. O licenciamento existente permanece inalterado; nenhum requisito de token ou royalty é introduzido. |
| Arkhe é exclusivamente capaz de garantir agentes autônomos em conformidade | Não suportado | Descrever vínculos verificáveis específicos e controles testados sem exclusividade nem garantias absolutas. |

## 2. Terminologia

Utilize **camada de evidência e autorização** (*evidence and authorization layer*), **kernel de verificação** (*verification kernel*) ou **responsabilização criptográfica** (*cryptographic accountability*) em materiais técnicos e de produto. Evite traduzir a linguagem fiduciária fornecida em afirmações de que o Arkhe cria um trust jurídico, arranjo de custódia, certificação regulatória ou dever fiduciário.

Separe cinco perguntas em cada resultado: Quais bytes foram verificados? Qual chave os assinou? Por que essa chave é confiável? Qual política autorizou qual ação? O que, se houver, foi observado de forma independente sobre a execução?

Descrição delimitada sugerida para o produto: "O Arkhe vincula ações protegidas a evidências assinadas e decisões explícitas de política, com verificação portável contra raízes de confiança configuradas de forma independente." Trata-se de uma declaração de capacidade delimitada, não de uma promessa de que a infraestrutura jamais possa falhar.

## 3. Decisões técnicas propostas para revisão

| ID | Decisão | Motivo / questão em aberto |
| --- | --- | --- |
| ADR-C01 | Manter separados os perfis do Arkhe pai e do AGI | Prevenir incompatibilidades silenciosas de confiança e codificação. |
| ADR-C02 | Priorizar fluxo de trabalho de codificação durável | A coordenação em memória existente é uma restrição de release mais imediata do que adicionar outro frontend. |
| ADR-C03 | Separar autorização de despacho e de efeito | A criação no provedor deve ser controlada antes que exista evidência pós-execução. |
| ADR-C04 | Reutilizar B0 como ponto de partida de ancoragem | Evitar declarar o protótipo existente ausente ou duplicá-lo. |
| ADR-C05 | Tratar atestação de validadores como qualificação separada | Política de onboarding, evidência de hardware, participação no consenso e identidade organizacional exigem vínculos distintos. |
| ADR-C06 | Escolher primeiro uma única plataforma de atestação | Declarações e medições entre plataformas não são intercambiáveis. |
| ADR-C07 | Detectar conflitos antes de projetar penalidades financeiras | Atribuição correta e tratamento de falhas benignas precedem a aplicação econômica. |
| ADR-C08 | Manter provas privadas de política como pesquisa | Declaração de circuito, solidez, privacidade e vínculo de ação permanecem em aberto. |
| ADR-C09 | Preservar licenças e termos comerciais | Uma especificação não autoriza novos direitos, taxas, tokens ou royalties. |
| ADR-C10 | Manter padrões operacionais proporcionais a necessidades medidas | Service mesh, múltiplas filas ou microsserviços não são obrigatórios apenas por constarem em um catálogo de padrões. |

Estas ADRs são decisões propostas, não alterações retroativas às políticas existentes. O status de aprovação permanece pendente.

## 4. Referências primárias verificadas

Todas as referências web abaixo foram consultadas em 21 de outubro de 2026. Elas são documentação externa, não snapshots imutáveis nem evidência de implantação local. Fixe releases/commits exatos durante a implementação.

- **R1:** [Anúncio do Polygon CDK Besu](https://polygon.technology/blog/introducing-cdk-besu), publicado em 19 de outubro de 2026. Usado para contexto de produto; o runbook técnico restringe sua interpretação.
- **R2:** [Runbook oficial do CDK Besu](https://github.com/0xPolygon/cdk-besu). Usado para correções de modelo de implantação/segurança. As premissas de signatários devem ser revisadas na versão selecionada do contrato.
- **R3:** [Configuração QBFT do Besu](https://docs.besu-eth.org/private-networks/how-to/configure/consensus/qbft). Usado para assinaturas de validadores, associação e premissas de quórum.
- **R4:** [Documentação NVIDIA Attestation](https://docs.nvidia.com/attestation/index.html). Usado para identificar componentes nativos de verificação de GPU e trabalho de perfil suportado.
- **R5:** [Guia do usuário do NVIDIA Attestation Rust SDK](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/2.0.0/sdk-rust/user_guide.html). Usado para verificação nativa e requisitos de nonce emitido pelo verificador.
- **R6:** [Referência REST do Jules](https://developers.google.com/jules/api/reference/rest). Usado para contratos de sessão/atividade; capacidades da conta do provedor e comportamento atual em alpha requerem qualificação ao vivo.
- **R7:** [Especificação SLSA v1.2](https://slsa.dev/spec/v1.2/). Usado para requisitos delimitados de cadeia de suprimentos, não como reivindicação de conformidade atingida.

## 5. Referências de baseline local

- **L1:** [Arquitetura do AGI Coder](../../../agi-coder/docs/ARCHITECTURE.md) e [escopo de implementação](../../../agi-coder/docs/IMPLEMENTATION.md).
- **L2:** [Maturidade do AGI Coder](../../../agi-coder/docs/MATURITY.md) e [validação histórica](../../../agi-coder/docs/VALIDATION.md). Os resultados são reportados por esses documentos e não foram reexecutados nesta tarefa.
- **L3:** [Protótipo existente de ancoragem Besu B0](../../../ops/besu/README.md).
- **L4:** [Implementação parcial de atestação de carga de trabalho](../../security/WORKLOAD-ATTESTATION-2026-10-18.md), incluindo o journal durável existente do workspace pai.
- **L5:** [Perfil AGI/MMR/v1](../../../agi-coder/specs/agi-coder/mmr-profile.md), [contrato de intenção atual](../../../agi-coder/crates/agi-coder-core/src/work_intent.rs), [WER](../../../agi-coder/crates/agi-coder-core/src/wer.rs), [gate](../../../agi-coder/crates/agi-coder-kernel/src/containment.rs) e [journal](../../../agi-coder/crates/agi-coder-journal/src/lib.rs).
- **L6:** [Roadmap de implementação do workspace pai](../../IMPLEMENTATION-ROADMAP.md), que registra limitações adicionais de admissão nativa, custódia, contenção e operação.

O Anexo A fornece a tese de integração Besu; o Anexo B fornece o monorepo, auditorias históricas do Jules, DePIN, padrões arquiteturais e material comercial. Seus caminhos locais e digests SHA-256 estão registrados no [manifesto de fontes](source-manifest.json). O manifesto gera impressões digitais de fontes inspecionadas selecionadas, não de todo o workspace ou de sites remotos.

## 6. Mapa de cobertura dos anexos

Os intervalos de linhas referem-se ao Anexo B conforme fornecido, não a arquivos-fonte executáveis.

| Seção de entrada | Tratamento neste pacote |
| --- | --- |
| Anexo A: tese Besu e quatro pilares | Seções 9–11 da Especificação; WP-08 a WP-12; fronteiras corrigidas de prova e autoridade |
| B, linhas 1–275: árvore do AGI Coder e proposta de componentes | Inventário de baseline existente; Seções 2–7 da especificação; WP-00 a WP-07 |
| B, linhas 276–431: lacunas de agente de codificação e ordem de integração | Metas de capacidade delimitadas, planejamento persistente, verificação independente, piloto faseado |
| B, linhas 432–6382: rascunhos do Jules e auditorias repetidas | Vínculos consolidados, admissão antes do despacho, replay, canonicalização, gate e requisitos de evidência; código obsoleto não é copiado |
| B, linhas 6383–6944: prova de conceito ilustrativa do Jules | Fluxo provedor-para-runner; distinção explícita entre placeholders, observações e execução qualificada |
| B, linhas 6945–7754: arquitetura e economia DePIN | Seção 10 da Especificação; WP-09/11; evidência de conflito separada de aplicação financeira; cifras comerciais excluídas |
| B, linhas 7755–8180: roadmaps de aprendizado de engenharia | Habilidades de apoio para isolamento de runner, serving, CI, observabilidade e operações de plataforma; não é requisito criar um currículo separado |
| B, linhas 8181–8413: catálogo de padrões de sistemas distribuídos | Seção 13 da Especificação e WP-02/13; adotar padrões conforme necessidades medidas em vez de importar o catálogo inteiro |
| B, linhas 8414–8490: posicionamento de produto e declarações comerciais | Redação de capacidade delimitada; estatísticas não verificadas, precificação, previsões jurídicas e reivindicações de exclusividade excluídas |
| B, linhas 8491–8616: resumo de sinergia do Jules | Provedor substituível, verificação controlada pelo host, revisão delimitada, recibos independentes e qualificação ao vivo explícita |

Os anexos são tratados como insumos de design. Código de implementação e execução externa estão fora do escopo deste pacote de documentação.
