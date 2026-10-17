# Arkhe MMR Profile v1 Specification

**ProfileRef Digest (BLAKE3):** 4d568dd467acc25fc84d6613e42220faa74f1e5c3725207f76ed5ba754e64069
**Version:** 1.0

## 1. Domain Separation
The profile employs strict domain separation using BLAKE3 as the hashing function:
*   **Leaf Nodes:** `LeafHash = BLAKE3(0x00 || leaf)`
*   **Internal Nodes:** `NodeHash = BLAKE3(0x01 || left || right)`

## 2. Bagging Algorithm
The bagging process combines the Merkle peaks into a single MMR root.
*   **Order:** Peaks are bagged from right to left (the smallest/rightmost peaks are combined first).
*   **Size Prefix:** To prevent cross-size confusion, the total size of the MMR (number of leaves) is prepended to the hash during the bagging phase. The size is serialized as an 8-byte little-endian unsigned integer (`uint64`).
*   **Bagging Function:** The combination of an accumulator (`acc`) with a peak (`peak_i`) is calculated as:
    `H(size || peak_i || acc) = BLAKE3(size_bytes || peak_i || acc)`
    where `size_bytes` is the 8-byte little-endian representation of the total number of leaves.

## 3. Index Convention
*   **Leaves:** The first leaf is at index 0 and is placed at the leftmost position in the tree structure. Append operations add leaves to the right.

## 4. Example Root Calculation
Given `n` leaves, the leaves are partitioned into a set of perfect Merkle trees (peaks) whose sizes are descending powers of 2.
If the peaks from left to right are $P_1, P_2, \dots, P_k$:
1. $acc = P_k$
2. For $i$ from $k-1$ down to $1$:
   $acc = BLAKE3(size\_bytes || P_i || acc)$
3. $Root = acc$
