# arkhe-depin

Normalização de recibos DePIN e verificação offline de inclusão:
implementações de `ReceiptAdapter` (`Gensyn`, `Filecoin`, `Helium`, `Vangrid`),
`CompositeProof` e um verificador offline de fixture `NrasAttestationPort`.

Execute `cargo test -p arkhe-depin` a partir da raiz do workspace.

Os DTOs de provedor são esquemas propostos de integração, **não** formatos wire upstream
autenticados. As fixtures são sintéticas; assinaturas são deliberadamente falsas quando
presentes. A normalização valida a estrutura e produz bytes JSON tipados determinísticos;
ela não verifica assinaturas de provedores nem resultados de arbitragem. Representações
JSON alternativas devem primeiro ser decodificadas no DTO e normalizadas.

`CompositeProof::anchor` compromete todos os campos normalizados do recibo e evidência
opaca opcional de hardware após despachar a validação por `DePINProvider`.
`verify` recalcula esse compromisso e verifica a inclusão offline contra um
`Checkpoint` confiável separadamente. Um checkpoint carregado dentro de uma prova não confiável
é insuficiente para estabelecer autenticidade. Provas referem-se ao snapshot na
criação; appends posteriores não atualizam provas antigas. O construtor em memória retém
todas as folhas e destina-se a testes de integração e pequenos lotes, não a
armazenamento persistente de produção.

Inclusão prova bytes comprometidos, não hardware físico, cena real, computação
correta ou alegações autenticadas de provedor. Evidência de hardware é comprometida,
mas não validada pelo próprio `CompositeProof`.

## Porta de fixture NRAS

`NrasAttestationPort` verifica JWTs HS256 contra um perfil de fixture JWKS fixado
(`arkhe-nras-fixture-v1`) com vínculo de nonce e atualidade. Os vereditos são
`Verified`, `Denied` ou `Unsupported`. Um JWT decodificado por si só nunca representa sucesso.
NVIDIA NRAS ao vivo (`nras.attestation.nvidia.com`) **não** está implementado nesta
fatia; nenhum stub permissivo de verificação é fornecido. Verificação universal PPCIE
não é adotada.

## Composição

A composição entre camadas com observações de distribuição P2P vive em
`arkhe-network`. Slashing e política de admissão no kernel permanecem fora de escopo.

Interoperabilidade real com Verde / Filecoin / Helium / Vangrid permanece pendente:
obtenha recibos respaldados por proveniência, confirme esquemas upstream e transcrições
assinadas, configure raízes de confiança e adicione verificação de assinatura antes de
reivindicar integração de produção.
