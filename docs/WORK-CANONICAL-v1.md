# Perfil de identidade de trabalho: AKG-CBOR-v1

`ObjectDigest = BLAKE3-256(DomainObject || CanonicalBytes(UnsignedProjection(x)))`.
Os domínios incluem o NUL terminador: `AKG:WORKINTENT:v1\0`, `AKG:WER:v1\0`.
Não há prefixo CBOR adicional nem tag de perfil.

A projeção não assinada é um mapa de comprimento definido com os nomes de campo das structs Rust.
Ambos os tipos atuais não possuem campos de assinatura, digest ou transporte a excluir.
A projeção enumera campos explicitamente, de modo que adicionar campos de envelope não
altera silenciosamente a identidade. Valores inteiros usam a codificação mais curta; timestamps
com sinal incluem todo o intervalo `i64`. Digests são strings de bytes CBOR de 32 bytes,
referências são arrays ordenados (duplicatas preservadas) e variantes de enum são seus nomes
UTF-8 exatos. Texto é preservado sem normalização. `Option` codifica como `null` ou seu valor;
uma string vazia é distinta de `null`. Entradas de mapa são ordenadas lexicograficamente pelos
bytes da chave codificada (codificação determinística central da RFC 8949). Floats e valores
de comprimento indefinido ficam fora dessas projeções tipadas.

`operation_id`, referências de autorização e identificadores de episódio permanecem como
protocolos de referência separados; esta mudança versiona apenas os dois digests de objeto
solicitados. Identificadores de objeto `v0-REF` existentes devem ser migrados explicitamente,
não reinterpretados.

## Verificação independente

`python scripts/generate_work_vectors.py` gera `tests/golden_vectors.json`
usando CBOR da biblioteca padrão do Python e a implementação independente de BLAKE3
copiada do gerador congelado da Fase 1. Ele não invoca Rust nem subprocesso de hash.
O teste golden em Rust compara tanto os bytes CBOR quanto os digests separados por domínio.
A regeneração mantém `READY` apenas para vetores previamente validados reproduzidos de forma exata;
fixtures novas ou alteradas permanecem em `PENDING_RUST_VALIDATION` até que o Rust passe.

`python scripts/cognition_conformance.py` audita fronteiras e invoca implementações reais de
percepção, RAG, metacognição, modelo de mundo, aprendizado e agente.
Seu teste de integração verifica evidências encadeadas e rejeição para WER ausente,
parada de emergência, política negada e política inconclusiva. Isso não estabelece
todos os requisitos futuros de governança em `tests/negative_cases.md`.
