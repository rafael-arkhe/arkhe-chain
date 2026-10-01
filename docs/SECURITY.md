# Modelo de Segurança & Criptografia — Arkhe OS

## 1. Princípios de Segurança Zero-Trust

O Arkhe OS opera sob o princípio de **Zero-Trust Direto e Contínuo**. Nenhuma entidade — seja um processo local, nó de rede, módulo de IA ou interface móvel — possui confiança implícita.

1. **Atestação Antes da Execução**: Todo componente deve apresentar prova criptográfica válida antes de receber recursos.
2. **Identificadores Internos Isolados**: Nós e âncoras de confiança utilizam o prefixo `arkhe:` (ex: `arkhe:reference-node-2026`). *Nota*: Estes não representam DIDs W3C.
3. **Comportamento Fail-Closed**: Em caso de falha de validação, timeout ou corrupção de memória, o sistema encerra a transação e bloqueia o contexto imediatamente.

---

## 2. Primitivas Criptográficas Avançadas

### Criptografia Pós-Quântica (PQC)
- **Assinaturas Digitais (ML-DSA / FIPS 204)**: O Arkhe integra assinaturas baseadas em reticulados (Module-Lattice-Based Digital Signature Standard) para garantir imunidade contra ataques por computadores quânticos.

### Provas de Conhecimento Zero (ZK-SNARKs)
- **Sistema Prover Groth16**: Construído sobre a curva elíptica pairing-friendly **BLS12-381**.
- Utilizado para provar a validade da transição de estado no módulo `arkhe-logos-blend` sem expor dados confidenciais do usuário.

### Função de Hashing de Alta Velocidade
- **BLAKE3**: Utilizado para computação de árvores de Merkle, verificação de integridade de arquivos e hashes de blocos do SO.
- Taxa de transferência significativamente superior ao SHA-256/SHA-3 com resistência garantida a ataques de extensão de tamanho.

### Cifragem Autenticada (AEAD)
- **ChaCha20-Poly1305**: Cifragem de fluxos de dados locais e canais de comunicação móveis com autenticação de mensagem integrada.
- Proteção contra vazamentos de memória via trait `Zeroize` para limpeza proativa de chaves em RAM.

---

## 3. Atestação de Hardware (TPM 2.0)

O crate `arkhe-consensus-tpm` interfaceia diretamente com os chips TPM 2.0 (Trusted Platform Module) do hardware host.

- **Verificação de Registradores PCR**: Os registradores PCR (Platform Configuration Registers) são lidos e validados na inicialização.
- **Medição do Boot**: Garante que o firmware, o bootloader (Limine) e o kernel do Arkhe OS não foram adulterados offline.

---

## 4. Segurança no Servidor MCP de IA

O Servidor MCP (`arkhe-ai-mcp`) implementa salvaguardas rígidas contra injeção de prompt e exfiltração de contexto:

- **Enquadramento Rígido de Contexto (`arkhe-ai-context`)**: Todo prompt enviado aos modelos é sanitizado e envelopado em frames delimitados.
- **Validação de Invariantes de Roteamento (`arkhe-ai-routing`)**: Requisições contendo instruções tóxicas ou tentativas de substituição de sistema ativam o bloqueio fail-closed.
- **Zero-Persistence Default**: Contextos de IA não persistem em disco a menos que explicitamente assinados e autorizados pelo nó de governança.

---

## 5. Matriz de Ameaças & Mitigações

| Ameaça | Impacto | Mitigação no Arkhe OS |
|---|---|---|
| **Ataque Quântico Shor** | Quebra de RSA/ECC | Assinaturas PQC ML-DSA (NIST FIPS 204) |
| **Tamper em Imagem ISO/Boot** | Modificação do SO | Medição TPM 2.0 + Verificação de Hash no Boot |
| **Injeção de Prompt em LLM** | Execução de comandos | Sanitização e validação em `arkhe-ai-verify` |
| **Vazamento de Chaves na RAM** | Leitura de memória | Limpeza proativa com `zeroize` em rust |
| **Sobrecarga no Mobile** | Crash do app / DoS | Limite estrito de memória (< 15MB RSS) |
