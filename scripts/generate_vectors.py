import blake3
import struct
import json

def leaf_hash(data):
    return blake3.blake3(b'\x00' + data).digest()

def node_hash(left, right):
    return blake3.blake3(b'\x01' + left + right).digest()

def build_perfect_tree(leaves):
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    mid = len(leaves) // 2
    left = build_perfect_tree(leaves[:mid])
    right = build_perfect_tree(leaves[mid:])
    return node_hash(left, right)

def get_proof(leaves, index):
    size = len(leaves)
    size_bytes = struct.pack('<Q', size)

    n = size
    temp_n = n
    temp_offset = 0
    peak_info = []
    while temp_n > 0:
        p = 1
        while p * 2 <= temp_n:
            p *= 2
        peak_hash = build_perfect_tree(leaves[temp_offset:temp_offset+p])
        peak_info.append((temp_offset, p, peak_hash))
        temp_offset += p
        temp_n -= p

    target_peak_idx = -1
    for i, (off, p_size, phash) in enumerate(peak_info):
        if off <= index < off + p_size:
            target_peak_idx = i
            break

    off, p_size, phash = peak_info[target_peak_idx]

    proof_hashes = []
    proof_directions = []

    curr_off = off
    curr_size = p_size
    curr_idx = index

    # bottom-up arrays
    ph_temp = []
    pd_temp = []

    while curr_size > 1:
        mid = curr_off + curr_size // 2
        if curr_idx < mid:
            sibling_hash = build_perfect_tree(leaves[mid:curr_off+curr_size])
            ph_temp.append(sibling_hash.hex())
            pd_temp.append("right")
            curr_size = curr_size // 2
        else:
            sibling_hash = build_perfect_tree(leaves[curr_off:mid])
            ph_temp.append(sibling_hash.hex())
            pd_temp.append("left")
            curr_off = mid
            curr_size = curr_size // 2

    ph_temp.reverse()
    pd_temp.reverse()

    proof_hashes.extend(ph_temp)
    proof_directions.extend(pd_temp)

    peaks = [p[2] for p in peak_info]

    if len(peaks) > 1:
        if target_peak_idx < len(peaks) - 1:
            acc = peaks[-1]
            for i in range(len(peaks)-2, target_peak_idx, -1):
                acc = blake3.blake3(size_bytes + peaks[i] + acc).digest()
            right_bag = acc
            proof_hashes.append(right_bag.hex())
            proof_directions.append("bag_right")

        for i in range(target_peak_idx - 1, -1, -1):
            left_peak = peaks[i]
            proof_hashes.append(left_peak.hex())
            proof_directions.append("bag_left")

    return proof_hashes, proof_directions

def get_root(leaves):
    size = len(leaves)
    size_bytes = struct.pack('<Q', size)

    n = size
    temp_n = n
    temp_offset = 0
    peaks = []
    while temp_n > 0:
        p = 1
        while p * 2 <= temp_n:
            p *= 2
        peak_hash = build_perfect_tree(leaves[temp_offset:temp_offset+p])
        peaks.append(peak_hash)
        temp_offset += p
        temp_n -= p

    acc = peaks[-1]
    for p in reversed(peaks[:-1]):
        acc = blake3.blake3(size_bytes + p + acc).digest()
    return acc.hex()

def test_mmr():
    base_leaves = [bytes.fromhex(f"{i+1:064x}") for i in range(7)]

    vectors = []
    configs = [
        (1, 0),
        (3, 2),
        (4, 2),
        (5, 2),
        (7, 2)
    ]

    for size, target_index in configs:
        leaves = base_leaves[:size]
        root = get_root(leaves)
        proof_h, proof_d = get_proof(leaves, target_index)

        vectors.append({
            "size": size,
            "target_index": target_index,
            "root_hash_hex": root,
            "inclusion_proof_hashes": proof_h,
            "inclusion_proof_directions": proof_d
        })

    print(json.dumps(vectors, indent=2))

if __name__ == "__main__":
    test_mmr()
