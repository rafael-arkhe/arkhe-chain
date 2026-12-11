# Arkhe: Especificação Técnica Consolidada e Plano de Implementação

Data: 21 de outubro de 2026. Idioma: Português (BR). Status: proposta para revisão.

Este pacote consolida os dois anexos fornecidos em um design implementável. Ele reconcilia seus rascunhos sobrepostos e correções de auditoria com o workspace existente e a documentação primária atual. Trata-se de uma especificação, não de uma release de implementação, certificação de segurança, aprovação de implantação ou reivindicação de AGI.

| Documento | Finalidade |
| --- | --- |
| [Especificação técnica](TECHNICAL-SPECIFICATION.md) | Escopo, baseline atual, fronteiras de confiança, contratos, requisitos e arquitetura de integração |
| [Plano de implementação](IMPLEMENTATION-PLAN.md) | Pacotes de trabalho ordenados por dependência, responsáveis, entregáveis, testes de aceite e gates de release |
| [Declarações e decisões](CLAIMS-AND-DECISIONS.md) | Correções às declarações de origem, decisões em aberto e referências de origem |
| [Manifesto de fontes](source-manifest.json) | Impressões digitais SHA-256 dos anexos e dos arquivos locais selecionados de baseline inspecionados para este pacote |

A primeira entrega recomendada é um fluxo de trabalho de codificação durável e controlado por evidências, capaz de sobreviver a reinicializações e reconciliar efeitos externos incertos. A ancoragem no Besu estende o protótipo existente. Atestação de validadores, qualificação de hardware DePIN, conectividade Agglayer e provas privadas de política são trilhas separadas com seus próprios gates de aceite.

Os componentes existentes do `agi-coder` utilizam um perfil de protocolo (wire profile) distinto do workspace Arkhe pai. Este pacote não funde suas raízes de confiança, migrações, perfis de hash nem reivindicações de maturidade.

Nenhum código-fonte de runtime, política de produção, chave, licença, migração ou implantação foi alterado para produzir este pacote. Resultados históricos de testes locais são atribuídos aos seus relatórios existentes; nenhuma suíte de testes de aplicação foi reexecutada para esta tarefa exclusiva de documentação.
