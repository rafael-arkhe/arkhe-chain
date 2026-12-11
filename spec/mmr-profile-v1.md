# Especificação do Perfil MMR v1 do Arkhe

**ProfileRef Digest (BLAKE3):** 4d568dd467acc25fc84d6613e42220faa74f1e5c3725207f76ed5ba754e64069
**Versão:** 1.0

## 1. Separação de Domínio
O perfil emprega separação estrita de domínio usando BLAKE3 como função de hash:
*   **Nós Folha:** `LeafHash = BLAKE3(0x00 || leaf)`
*   **Nós Internos:** `NodeHash = BLAKE3(0x01 || left || right)`

## 2. Algoritmo de Bagging (Agrupamento de Picos)
O processo de bagging combina os picos Merkle em uma única raiz MMR.
*   **Ordem:** Os picos são agrupados da direita para a esquerda (os picos menores/mais à direita são combinados primeiro).
*   **Prefixo de Tamanho:** Para evitar confusão entre tamanhos distintos, o tamanho total da MMR (número de folhas) é prefixado ao hash durante a fase de bagging. O tamanho é serializado como um inteiro sem sinal little-endian de 8 bytes (`uint64`).
*   **Função de Bagging:** A combinação de um acumulador (`acc`) com um pico (`peak_i`) é calculada como:
    `H(size || peak_i || acc) = BLAKE3(size_bytes || peak_i || acc)`
    onde `size_bytes` é a representação little-endian de 8 bytes do número total de folhas.

## 3. Convenção de Índices
*   **Folhas:** A primeira folha está no índice 0 e é posicionada na extremidade esquerda da estrutura da árvore. Operações de acréscimo (append) adicionam folhas à direita.

## 4. Exemplo de Cálculo da Raiz
Dadas `n` folhas, as folhas são particionadas em um conjunto de árvores Merkle perfeitas (picos) cujos tamanhos são potências decrescentes de 2.
Se os picos da esquerda para a direita são $P_1, P_2, \dots, P_k$:
1. $acc = P_k$
2. Para $i$ de $k-1$ até $1$ (em ordem decrescente):
   $acc = BLAKE3(size\_bytes || P_i || acc)$
3. $Root = acc$
