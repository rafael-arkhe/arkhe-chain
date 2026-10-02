# Especificação de Extensões e Formatos do Corpus Arkhe OS

## Visão Geral

Esta especificação estabelece o catálogo canónico de extensões e formatos de ficheiros suportados, consumidos ou gerados pelo **Arkhe OS** ao longo das suas 5 camadas arquiteturais. A ausência ou não-reconhecimento destes formatos compromete afirmações de operabilidade, interoperabilidade, auditabilidade e verificação formal do sistema.

---

## Matriz Geral de Prioridades

| Nível | Prioridade | Impacto no Sistema | Falsificador Geral |
|---|---|---|---|
| **P0** | **Bloqueia Funcionamento** | O sistema não é operável como SO/servidor runtime real | Falha ao arrancar daemons, persistir dados com durabilidade ou montar/instalar o sistema |
| **P1** | **Bloqueia Integração** | O sistema é funcional internamente, mas isolado do ecossistema | Ferramentas externas (GitHub, CI/CD, scanners OWASP) rejeitam outputs do Arkhe |
| **P2** | **Bloqueia Rigor** | Declarações de verificação formal tornam-se aspirações não verificáveis | Ausência de provas e modelos verificáveis por software de verificação formal |
| **P3** | **Bloqueia Distribuição** | O sistema não pode ser instalado ou distribuído aos utilizadores em formatos comuns | Utilizador não consegue obter ou executar a distribuição |
| **P4** | **Bloqueia Análise** | Análise e auditoria em larga escala de telemetria/ledgers tornam-se inviáveis | Análises analíticas de eventos e contextos requerem parsing manual exaustivo |

---

## 1. Attestation e Supply Chain (P1)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.spdx`** / **`.spdx.json`** | SPDX Software Bill of Materials (SBOM) | Gate 0 (sanitização) necessita de inventário de componentes. Sem SBOM, "verificado" não sabe o que verificou | `arkhe-os-verify` (Gate 0) | Consumidores externos e scanners de compliance rejeitam o artefacto emitido pelo Gate 0 |
| **`.cdx.json`** | CycloneDX SBOM | Alternativa ao SPDX, padrão no ecossistema de containers e análise OWASP | `arkhe-os-verify` (Gate 0 / Container Audit) | Scanners OWASP Dependency-Check e Trivy falham ao ler a proveniência de containers |
| **`.intoto.jsonl`** | in-toto Attestation | Formato canónico de attestation do Sigstore/Fulcio referenciado no corpus | `arkhe-os-verify` (Gate 2/3) / `arkhe-ai-verify` | Integração Sigstore real não funciona; o verificador permanece como stub simulação |
| **`.dsse`** | Dead Simple Signing Envelope | Envelope assinado usado por bundles Sigstore v0.3 | `arkhe-os-verify` / `arkhe-ai-verify` | Impossível deserializar e validar bundles Sigstore v0.3 |
| **`.slsa`** | SLSA Provenance | Prova que um build seguiu um processo conhecido; formato para publicar os 8 estágios do `arkhe-os-build` | `arkhe-os-build` / `arkhe-os-verify` | Builds do Arkhe OS não são verificáveis externamente por ecossistemas SLSA Level 3+ |
| **`.vex`** | Vulnerability Exploitability eXchange | Declaração contextualizada de não-afetação de vulnerabilidades (ex: "esta CVE não afeta o nosso caso de uso") | `arkhe-code-review` / `arkhe-os-verify` | Relatórios de segurança reduzem-se a alertas binários sem capacidade de supressão fundamentada |
| **`.osv`** | Open Source Vulnerability format | Formato standard para advisories de vulnerabilidade (Google, GitHub) | `arkhe-code-review` | Consultas de vulnerabilidade por CVE-ID isolado não possuem contexto de ecossistema ou versão afetada |
| **`.sarif`** | Static Analysis Results Interchange Format | Formato standard de exportação de achados de análise estática | `arkhe-code-review` (`JudgeResult`) | Resultados da auditoria estática do Arkhe não podem ser importados pelo GitHub Security Tab ou CI/CD |

---

## 2. Artefactos Criptográficos (P0 / P1)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.pem`** | Privacy Enhanced Mail (certificados/chaves) | Certificados emitidos por Fulcio e chaves do Trust Anchor do Arkhe | `arkhe-os-core` / `arkhe-os-verify` | Impossível carregar a cadeia de certificados do Trust Anchor a partir de ficheiros standard |
| **`.der`** | Distinguished Encoding Rules (binário) | Formato binário de certificados X.509 usado em atestação TPM 2.0 e TLS | `arkhe-consensus-tpm` / `arkhe-os-verify` | Atestação de hardware TPM 2.0 falha ao decodificar credenciais de EK/AK |
| **`.crt`** / **`.cer`** | Certificate | Certificados de raiz de confiança e intermédios | `arkhe-os-verify` | Não há representação em ficheiro para a cadeia de confiança da autoridade de atestação |
| **`.key`** | Private key | Chave privada local (Ed25519, ML-DSA-65 FIPS 204) | `arkhe-crypto-sharing` / `arkhe-os-core` | Chaves privadas de nó não podem ser persistidas de forma estruturada em disco |
| **`.pub`** | Public key | Chave pública para verificação offline e distribuição | `arkhe-os-verify` | Impossível distribuir chaves públicas de validação para verificadores desconectados |
| **`.jwk`** / **`.jwks`** | JSON Web Key / Set | Formato OIDC para chaves públicas de emissores de identidade | `arkhe-os-verify` (Gate 2 - Identity) | Políticas de identidade OIDC do Gate 2 não conseguem obter chaves públicas do emissor |
| **`.jwt`** | JSON Web Token | Token de identidade OIDC necessário para requisições do Fulcio | `arkhe-os-verify` / `arkhe-ai-verify` | Fluxo keyless do Sigstore falha ao autenticar o requisitante de certificado |
| **`.sig`** | Detached signature | Assinatura separada em formato binário para retrocompatibilidade | `arkhe-os-verify` | Impossível verificar artefatos legados assinados via detached signature |
| **`.asc`** | ASCII-armored signature | Assinatura GPG legível por humanos | `arkhe-os-build` / Auditorias | Auditores humanos não conseguem validar assinaturas via terminal sem conversão binária |
| **`.minisig`** | minisign signature | Assinatura simplificada e moderna para releases | `arkhe-os-build` | Ausência de mecanismo alternativo e leve de assinatura de binários de release |
| **`.age`** | age encryption | Encriptação moderna e segura de ficheiros e segredos | `arkhe-os-config` / `arkhe-os-core` | Segredos em repouso exigem dependência pesada de GPG legado |

---

## 3. Integração com o Sistema Operativo (P0)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.desktop`** | Desktop Entry | Integração com menus e seletores de ambientes gráficos | `arkhe-cli-tui` / Desktop | O Arkhe OS não surge nos menus de aplicações do ambiente gráfico do utilizador |
| **`.service`** | systemd unit | Definição de daemons de fundo (Kernel OS, WormGraph, Servidor MCP) | `arkhe-os-core` / `arkhe-ai-mcp` | Serviços do Arkhe exigem arranque manual via CLI após boot |
| **`.socket`** | systemd socket | Ativação do servidor MCP via socket UNIX/TCP sob procura | `arkhe-ai-mcp` | O servidor MCP de IA não pode ser ativado via socket-activation |
| **`.mount`** | systemd mount unit | Montagem declarativa de módulos isolados SquashFS | `arkhe-os-modules` | Módulos do SO não são montados no boot automaticamente no diretório-alvo |
| **`.target`** | systemd target | Agrupamento de fases de boot (ex: `verify-complete.target`) | `arkhe-os-boot` / `arkhe-os-verify` | Impossível condicionar o boot do sistema à conclusão total da verificação dos 4 Gates |
| **`.timer`** | systemd timer | Agendamento periódico de auditorias do WormGraph e validação de invariantes | `arkhe-os-wormgraph` / `arkhe-os-verify` | Ausência de scheduler interno para auditorias recorrentes de integridade |
| **`.rules`** | udev rules | Reconhecimento e atribuição de permissões a hardware TPM 2.0 e HSMs | `arkhe-consensus-tpm` | Dispositivos de hardware criptográfico não são detetados ou atribuídos às permissões corretas |
| **`.nft`** | nftables rules | Tabela e regras de firewall para tráfego Zero-Trust e pacotes IPv7 | `arkhe-ipv7` / `arkhe-os-core` | O sistema opera sem controlo e isolamento de tráfego de rede |
| **`.fstab`** | Filesystem table | Mapeamento de montagem de sistemas de ficheiros (bcachefs, ext4, zfs) | `arkhe-os-core` / Boot | Ponto de montagem de volumes persistentes falha durante a fase de inicialização |
| **`.crypttab`** | Encrypted volumes | Mapeamento de volumes encriptados LUKS para dados de runtime | `arkhe-os-core` | Dados persistentes sensíveis permanecem desprotegidos em texto claro no disco |
| **`.link`** | systemd-networkd link | Configuração de baixo nível de interfaces de rede físicas | `arkhe-os-core` / Network | Interfaces de rede não recebem parâmetros de link (MTU, MAC) definidos pelo SO |
| **`.network`** | systemd-networkd network | Configuração de atribuição de IP, DHCP e rotas | `arkhe-os-core` / Network | O sistema não configura conectividade de rede no arranque de forma declarativa |
| **`.netdev`** | systemd-networkd netdev | Criação de interfaces virtuais, bridges, VLANs e túneis IPv7 | `arkhe-ipv7` | Topologias de rede avançadas e túneis seguros não podem ser provisionados pelo SO |
| **`.conf`** | Generic configuration file | Configurações globais de daemons (systemd, PAM, sudoers, sshd) | `arkhe-os-config` | Impossível aplicar políticas de acesso de SO e PAM declarativamente |

---

## 4. Protocolo e Serialização (P1)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.proto`** | Protocol Buffers schema | Definição neutra de RPC e contratos de dados para interoperabilidade | `arkhe-ffi` / `arkhe-ai-mcp` | Comunicação com o servidor MCP requer SDK/bindings compilados exclusivamente em Rust |
| **`.capnp`** | Cap'n Proto schema | Protocolo de serialização zero-copy para IPC ultra-rápida | `arkhe-os-core` / IPC | Comunicação entre processos no mesmo nó introduz overhead severo de parsing |
| **`.fbs`** | FlatBuffers schema | Estrutura de dados binária zero-copy orientada a memória mapeada | `arkhe-mobile` / Memory | Compartilhamento de contexto de IA em dispositivos móveis exige deserialização pesada |
| **`.cbor`** | Concise Binary Object Representation | Formato binário estruturado compatível com JSON (IETF RFC 8949) | `arkhe-logos-blend` | Ausência de formato binário canónico padronizado internacionalmente para provas ZK |
| **`.msgpack`** | MessagePack format | Formato binário compacto e veloz para intercâmbio de contexto em APIs | `arkhe-ai-context` | Menores eficiências no transporte de contextos de IA pela rede local |
| **`.wit`** | WebAssembly Interface Types | Definição de contratos e interfaces tipadas para módulos WASM | `arkhe-os-modules` | Módulos e extensões WASM não possuem contrato tipado verificável em tempo de compilação |
| **`.wat`** | WebAssembly Text representation | Representação textual legível de módulos WASM para auditoria | `arkhe-os-modules` | Bytecode WASM compilado não pode ser inspecionado linha a linha por auditores de segurança |
| **`.avsc`** | Avro Schema | Definidor de esquemas evolutivos para fluxos de eventos do WormGraph | `arkhe-os-wormgraph` | Alterações de esquema no grafo de provenência quebram leitores antigos sem migração declarativa |

---

## 5. Empacotamento e Distribuição (P0 / P3)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`Dockerfile`** | Docker build definition | Receita estandardizada de compilação em container | `arkhe-os-build` / Deployment | Impossível construir e implantar o Arkhe em infraestruturas baseadas em Docker |
| **`Containerfile`** | Podman build definition | Alternativa OCI rootless para execução segura de containers | `arkhe-os-build` | Ambientes OCI sem daemon (Podman) falham no build automatizado |
| **`.dockerignore`** | Docker ignore rules | Lista de exclusão de artefatos temporários e segredos durante o build | Workspace Root | Ficheiros temporários, credenciais ou chaves privadas são copiados acidentalmente para a imagem Docker |
| **`.deb`** | Debian package | Pacote de instalação para distribuições Debian, Ubuntu e derivadas | `arkhe-os-build` | O Arkhe OS não pode ser instalado via gestor de pacotes `apt` |
| **`.rpm`** | RPM package | Pacote de instalação para Red Hat, Fedora, Rocky Linux e RHEL | `arkhe-os-build` | O Arkhe OS não pode ser instalado via gestor de pacotes `dnf` / `rpm` |
| **`.apk`** | Alpine package | Pacote de instalação otimizado para Alpine Linux | `arkhe-os-build` | Impossível utilizar o Arkhe em imagens minimalistas baseadas em Alpine |
| **`.pkg.tar.zst`** | Arch package | Pacote de instalação comprimido com Zstandard para Arch Linux | `arkhe-os-build` | Instalação nativa em distribuições Arch Linux inviabilizada |
| **`.flatpak`** | Flatpak package | Aplicação isolada em sandbox para computadores pessoais | `arkhe-cli-tui` / Desktop | O Arkhe OS TUI/GUI não pode ser distribuído como app isolada em desktop |
| **`.snap`** | Snap package | Formato de empacotamento autocontido da Canonical | `arkhe-os-build` | Distribuição através do ecossistema Snap Store indisponível |
| **`.appimage`** | AppImage executable | Binário portátil executável sem necessidade de instalação | `arkhe-cli-tui` / Desktop | Utilizadores não conseguem executar o Arkhe TUI de forma imediata sem dependências |
| **`.img`** | Disk image | Imagem raw de disco para inicialização em bare-metal e sistemas embedded | `arkhe-iso` / `arkhe-image-builder` | Não há formato direto para gravar em pen drives USB ou dispositivos ARM |
| **`.qcow2`** | QEMU disk format | Imagem de disco com aprovisionamento fino para hipervisores KVM/QEMU | `arkhe-iso` / `arkhe-image-builder` | Execução eficiente em ambientes de virtualização KVM inviabilizada |
| **`.raw`** | Raw disk format | Imagem binária pura de disco para gravação direta via `dd` | `arkhe-iso` / `arkhe-image-builder` | Impossível realizar deploy direto em discos rígidos/SSDs via ferramentas de baixo nível |
| **`.ova`** / **`.ovf`** | Open Virtualization Format | Appliance virtual para importação direta em VMware e VirtualBox | `arkhe-iso` / `arkhe-image-builder` | Falta de portabilidade direta entre hipervisores empresariais |
| **`.nix`** | Nix expression | Declaração determinística de build e ambiente bit-a-bit | `arkhe-os-build` | Builds reprodutíveis bit-a-bit não contam com suporte ao ecossistema Nix |

---

## 6. Dados e Durabilidade (P0 / P4)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.wal`** | Write-Ahead Log | Registo prévio de escrita para durabilidade do WormGraph após crash | `arkhe-os-wormgraph` | **INV-STATE-04** (durabilidade) é violado; um crash abrupto durante escrita corrompe o ledger |
| **`.sst`** | Sorted String Table | Ficheiro imutável de dados em disco (backend RocksDB) | `arkhe-os-wormgraph` | O armazenamento chave-valor de alta velocidade em disco não possui formato otimizado |
| **`.sqlite`** | SQLite database | Base de dados relacional embutida para índices de consulta rápida | `arkhe-ai-context` / `arkhe-os-wormgraph` | Consultas estruturadas de histórico e índices exigem leituras exaustivas em memória |
| **`.parquet`** | Columnar data format | Armazenamento colunar otimizado para análise de big data e auditoria | `arkhe-os-wormgraph` | Análise analítica e estatística de milhões de eventos de auditoria é computacionalmente inviável |
| **`.arrow`** / **`.feather`** | Apache Arrow format | Formato de memória colunar com zero-copy para pipelines analíticos | `arkhe-ai-context` / Analysis | Intercâmbio de contextos de IA e matrizes com ferramentas de análise exige cópias caras |
| **`.csv`** | Comma-separated values | Exportação tabular universal de dados de auditoria | `arkhe-os-wormgraph` / CLI | Exportação de relatórios restrita unicamente a estruturas JSON |
| **`.log`** | Plain text log file | Stream de eventos em texto plano para diagnósticos rápidos | `arkhe-os-core` | Diagnóstico imediato do Kernel exige interpretadores de logs estruturados |
| **`.journal`** | systemd journal format | Registo binário estruturado e indexado do SO | `arkhe-os-core` | Logs de arranque do Kernel não se integram com o `journalctl` do sistema operativo |

---

## 7. Configuração e Secrets (P0 / P1)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.env`** | Environment variables | Ficheiro local de variáveis de ambiente para alteração de runtime | `arkhe-os-config` | Impossível alterar parâmetros operacionais locais sem editar o binário ou código-fonte |
| **`.env.example`** | Environment template | Modelo documentado de variáveis necessárias para o operador | Root / Documentation | Operadores do sistema desconhecem as variáveis de ambiente suportadas |
| **`.sops.yaml`** | SOPS encrypted config | Regras de encriptação de segredos em repouso com chaves PQC/KMS | `arkhe-os-config` | Segredos de configuração são guardados sem encriptação no repositório ou no SO |
| **`.vault`** | HashiCorp Vault config | Ficheiro de integração e autenticação em cofres empresariais | `arkhe-os-config` | Impossível obter segredos dinâmicos de instâncias enterprise do HashiCorp Vault |
| **`.ini`** / **`.conf`** | Configuração legada Unix | Formato tradicional de parâmetros chave-valor de ferramentas do SO | `arkhe-os-config` | Ferramentas Unix tradicionais não conseguem ler ou modificar configurações do Arkhe |
| **`.toml`** | TOML configuration | Configuração padrão em Rust (`Cargo.toml`, `arkhe.toml`) | `arkhe-os-config` / Workspace | Ficheiro de configuração do runtime do Arkhe não possui sintaxe declarativa estandardizada |
| **`.kdl`** | KDL document | Documento de configuração estruturado e moderno para nó e políticas | `arkhe-os-config` | Alternativa moderna legível por humanos para representação de grafos de política indisponível |
| **`.gitconfig`** | Git configuration | Parâmetros de assinaturas criptográficas em commits de auditoria | Workspace / CI/CD | Commits de auditoria automatizada não são assinados criptograficamente pelo Git |
| **`.gitignore`** | Git ignore rules | Regras de isolamento de ficheiros não rastreados por crate | Workspace / Crates | Artefatos temporários de compilação ou ficheiros de chaves são adicionados ao repositório |
| **`.editorconfig`** | Editor formatting spec | Padronização de indentação e codificação entre editores de código | Workspace Root | Inconsistências de formatação e codificação entre diferentes editores de programadores |

---

## 8. Infraestrutura e Reprodutibilidade (P1 / P2)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.tf`** | Terraform code | Infraestrutura como Código (IaC) para aprovisionamento cloud | `arkhe-os-build` / Infra | Deploy do Arkhe OS na nuvem exige passos manuais não reprodutíveis |
| **`.tfstate`** | Terraform state | Registo do estado dos recursos aprovisionados | Infraestrutura | Recursos na nuvem tornam-se inoperáveis e órfãos após a primeira aplicação |
| **`.hcl`** | HashiCorp Config Language | Linguagem de declaração de serviços para HashiCorp Nomad/Consul | Infraestrutura | Impossível definir orquestração de containers e serviços Arkhe via Nomad |
| **`.patch`** | Patch file | Aplicação direta de alterações pontuais em código ou artefactos | `arkhe-code-review` / Build | Correções urgentes de segurança exigem sincronização total de repositórios |
| **`.diff`** | Diff file | Representação de diferenças de código para auditorias automatizadas | `arkhe-code-review` | O analisador estático não consegue avaliar exclusivamente a delta de um Pull Request |
| **`.lock`** | Lock file (`Cargo.lock`) | Congelamento estrito da árvore de dependências para compilação determinística | Workspace Root | Compilações em máquinas diferentes produzem binários distintos por variação de dependências |
| **`.checksum`** / **`.sha256`** | Checksum file | Verificação da integridade de ISOs, pacotes e binários transferidos | `arkhe-os-verify` / Release | Impossível validar se um download do Arkhe OS sofreu corrupção ou adulteração na rede |
| **`.manifest`** | Manifest file | Inventário exaustivo de ficheiros do sistema e respetivos CIDs | `arkhe-os-core` / `arkhe-os-verify` | Verificação de integridade em massa de todos os ficheiros do SO é inviável |

---

## 9. Formatos de IA Específicos (P1)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.h5`** / **`.hdf5`** | Hierarchical Data Format / Keras | Pesos e arquiteturas de modelos neurais legados em Keras/TensorFlow | `arkhe-ai-core` | Modelos neurais legados no formato HDF5 não podem ter a integridade auditada |
| **`.pb`** | TensorFlow GraphDef | Grafo binário congelado de execução do TensorFlow | `arkhe-ai-core` | Definições de modelo TensorFlow não podem ser validadas antes da inferência |
| **`.mlpackage`** | CoreML Modern Package | Pacote moderno de modelo de IA para execução no ecossistema Apple | `arkhe-mobile` | Modelos modernizados para iOS/macOS não podem ser verificados no dispositivo |
| **`.ptl`** | PyTorch Lightning checkpoint | Ponto de restauro e pesos de treino de modelos PyTorch Lightning | `arkhe-ai-core` | Modelos ajustados (*fine-tuned*) via PyTorch Lightning não podem ser carregados |
| **`.msgpack`** (config) | Binary Model Config | Configuração binária compacta de modelos de linguagem | `arkhe-ai-core` | Parâmetros de hipercarregamento de modelo codificados em binary config falham ao carregar |
| **`.tiktoken`** | OpenAI Tokenizer encoding | Mapeamento BPE de conversão de texto em tokens para modelos GPT | `arkhe-ai-context` | A contagem e corte da janela de contexto divergem dos tokenizadores oficiais da OpenAI |
| **`.model`** | SentencePiece tokenizer | Modelo de tokenização utilizado por arquiteturas LLaMA e Mistral | `arkhe-ai-context` | Impossível validar e medir o consumo exato de tokens para modelos open-source LLaMA |
| **`.vocab`** | Vocabulary file | Ficheiro de dicionário e vocabulário para tokenizadores WordPiece/BPE | `arkhe-ai-context` | Modelos com vocabulário customizado falham na verificação da janela de contexto |
| **`.spm`** | SentencePiece model binário | Formato binário do modelo SentencePiece para execução em edge | `arkhe-ai-context` / `arkhe-mobile` | Tokenizadores minimalistas em dispositivos móveis não conseguem ser validados |

---

## 10. Formatos de Verificação Formal (P2)

| Extensão / Formato | Descrição | Necessidade para o Arkhe OS | Ponto de Ligação Arquitetural | Falsificador Executável / Testável |
|:---|:---|:---|:---|:---|
| **`.lean`** | Lean 4 proof file | Código do assistente de provas matemático Lean 4 para atestação formal | `arkhe-os-verify` / Formal | Afirmações de verificação formal de invariantes não possuem prova verificável por computador |
| **`.tla`** | TLA+ specification | Especificação lógica formal da máquina de estados e protocolos distribuídos | `arkhe-logos-blend` / WormGraph | Invariantes de concorrência e ausência de *deadlocks* no WormGraph não são verificáveis |
| **`.cfg`** (TLA+) | TLA+ TLC model checker config | Configuração de parâmetros e restrições para o verificador TLC | Verification Suite | A especificação TLA+ do protocolo não pode ser executada pelo model checker TLC |
| **`.v`** | Coq proof source | Código de verificação formal no assistente de provas Coq | `arkhe-os-verify` | Teoremas de segurança provados em Coq não podem ser incorporados na suíte de auditoria |
| **`.thy`** | Isabelle/HOL theory | Teoria matemática e prova formal no assistente Isabelle/HOL | `arkhe-os-verify` | Provas formais baseadas na lógica de ordem superior do Isabelle não são integráveis |
| **`.smt2`** | SMT-LIB2 format | Entrada estandardizada para solucionadores SMT (Z3, CVC5) em análise estática | `arkhe-code-review` / `arkhe-os-verify` | Verificação automatizada de invariantes numéricos e de memória em código Rust/C inviabilizada |
| **`.saw`** | SAW script | Script do Software Analysis Workbench para provas de equivalência binária | `arkhe-os-verify` | Impossível provar que o binário compilado satisfaz exatamente a especificação em C/Rust |

---

## Vínculo dos Falsificadores com a Suíte de Testes

Cada uma das extensões especificadas possui um teste de falsificação que pode ser executado pelas ferramentas de integração do Arkhe OS. Se um formato pertencente às categorias **P0** ou **P1** não for reconhecido e parseado pelo respetivo crate, as afirmações de integridade do sistema são imediatamente declaradas **FALSAS** pelos scripts de verificação meta-invariante (`scripts/verify-meta-invariants.sh`).
