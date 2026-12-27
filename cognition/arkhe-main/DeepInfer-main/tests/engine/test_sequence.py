import struct

import numpy as np
import pytest
import torch  # noqa: F401  Load torch libraries before the C++ extension.

from deepinfer._C.engine import PrepareArgs, Sequence, SequenceData, SequenceMetadata, encode_compressed, prepare_decode_v4
from deepinfer.sampling_params import SamplingParams


def sequence_kwargs() -> dict[str, object]:
    sampling_params = SamplingParams(
        max_tokens=4,
        temperature=0.7,
        top_k=8,
        ignore_eos=True,
        prompt_logprobs=True,
    )
    sampling_params.eos_id = 2
    return {
        "seq_id": 7,
        "multi_modal_data": None,
        "block_size": 16,
        "request_id": "request",
        "user_id": "user",
        "sampling_params": sampling_params,
        "arrival_time": 1.5,
        "golden_token_ids": [9, 10],
    }


def test_sequence_from_token_array() -> None:
    # extra_tokens are concatenated on the Python side
    prompt = np.asarray([1, 2, 3], dtype=np.int32)
    seq = Sequence(
        prompt_token_ids=prompt,
        compressed_prompt_token_ids=prompt,
        **sequence_kwargs(),
    )

    assert seq.data.get_token_ids() == [1, 2, 3]
    assert seq.compressed_data.get_token_ids() == [1, 2, 3]


def test_sequence_from_token_array_compressed() -> None:
    # the compressed array is computed on the Python side (CompressedTokenizer.encode) and passed in:
    # in-table ids map through the lookup (×2), out-of-table ids (image token 100) get the -1 sentinel
    seq = Sequence(
        prompt_token_ids=np.asarray([1, 2, 3, 100], dtype=np.int32),
        compressed_prompt_token_ids=np.asarray([2, 4, 6, -1], dtype=np.int32),
        **sequence_kwargs(),
    )

    assert seq.data.get_token_ids() == [1, 2, 3, 100]
    assert seq.compressed_data.get_token_ids() == [2, 4, 6, -1]


def test_sequence_constructor_rejects_nonconforming_arrays() -> None:
    # construction contract: token inputs accept only int32, C-contiguous ndarrays (noconvert + check_),
    # non-int32 / non-contiguous / list inputs always raise TypeError (no silent conversion)
    src = np.asarray([1, 2, 3, 4, 5, 6], dtype=np.int32)
    strided = src[::2]  # not C-contiguous
    assert not strided.flags.c_contiguous
    for bad in (
        strided,  # non-contiguous
        np.asarray([1, 2, 3], dtype=np.int64),  # wrong dtype
        [1, 2, 3],  # a list is not an ndarray
    ):
        with pytest.raises(TypeError):
            Sequence(
                prompt_token_ids=bad,
                compressed_prompt_token_ids=np.asarray([1, 3, 5], dtype=np.int32),
                **sequence_kwargs(),
            )
    # the compressed array is equally strict
    with pytest.raises(TypeError):
        Sequence(
            prompt_token_ids=np.asarray([1, 2, 3], dtype=np.int32),
            compressed_prompt_token_ids=np.asarray([1, 2, 3], dtype=np.int64),
            **sequence_kwargs(),
        )
    # valid inputs are unaffected (int32, C-contiguous, including frombuffer views)
    ok = Sequence(
        prompt_token_ids=src,
        compressed_prompt_token_ids=np.frombuffer(np.asarray([1, 2, 3, 4, 5, 6], np.int32).tobytes(), np.int32),
        **sequence_kwargs(),
    )
    assert ok.data.get_token_ids() == [1, 2, 3, 4, 5, 6]


def test_sequence_from_token_array_frombuffer_view() -> None:
    prompt = np.frombuffer(struct.pack("3i", 1, 2, 3), dtype=np.int32)
    seq = Sequence(
        prompt_token_ids=prompt,
        compressed_prompt_token_ids=prompt,
        **sequence_kwargs(),
    )
    assert seq.data.get_token_ids() == [1, 2, 3]


def test_sequence_from_token_array_empty_prompt() -> None:
    prompt = np.empty(0, dtype=np.int32)
    seq = Sequence(
        prompt_token_ids=prompt,
        compressed_prompt_token_ids=prompt,
        **sequence_kwargs(),
    )
    assert seq.get_prompt_len() == 0
    assert seq.data.get_token_ids() == []


LOOKUP_TABLE = np.asarray([10, 20, 30, 40], dtype=np.int32)


def test_encode_compressed_maps_in_range() -> None:
    out = encode_compressed(np.asarray([0, 3, 1], dtype=np.int32), LOOKUP_TABLE, -1)
    assert out.dtype == np.int32
    np.testing.assert_array_equal(out, np.asarray([10, 40, 20], dtype=np.int32))


def test_encode_compressed_out_of_range_and_negative_to_sentinel() -> None:
    out = encode_compressed(np.asarray([4, -1, 100], dtype=np.int32), LOOKUP_TABLE, -7)
    np.testing.assert_array_equal(out, np.asarray([-7, -7, -7], dtype=np.int32))


def test_encode_compressed_empty_input() -> None:
    out = encode_compressed(np.empty(0, dtype=np.int32), LOOKUP_TABLE, -1)
    assert out.shape == (0,)
    assert out.dtype == np.int32


def test_encode_compressed_output_is_fresh_array() -> None:
    src = np.asarray([1, 2], dtype=np.int32)
    out = encode_compressed(src, LOOKUP_TABLE, -1)
    out[0] = 123
    np.testing.assert_array_equal(src, np.asarray([1, 2], dtype=np.int32))


@pytest.mark.parametrize(
    "bad",
    [
        [1, 2, 3],  # a list is not an ndarray
        np.asarray([1, 2, 3], dtype=np.int64),  # wrong dtype
        np.asarray([1, 2, 3, 4], dtype=np.int32)[::2],  # not C-contiguous
    ],
)
def test_encode_compressed_rejects_nonconforming_token_ids(bad: object) -> None:
    with pytest.raises(TypeError):
        encode_compressed(bad, LOOKUP_TABLE, -1)


def test_encode_compressed_rejects_2d_token_ids() -> None:
    with pytest.raises(ValueError):
        encode_compressed(np.zeros((2, 2), dtype=np.int32), LOOKUP_TABLE, -1)


def test_encode_compressed_rejects_bad_lookup_table() -> None:
    with pytest.raises(TypeError):
        encode_compressed(np.asarray([1], dtype=np.int32), np.asarray([1], dtype=np.int64), -1)


def _make_decode_prepare_args(
    *,
    out: dict[str, object] | None,
    max_ngram_size: int = 0,
    draft_tokens: list[int] | None = None,
    compressed_tokens: list[int] | None = None,
    seqlen_q: int = 2,
    seqlen_k: int = 3,
) -> PrepareArgs:
    seq_data = SequenceData([10, 20])
    compressed_seq_data = SequenceData(compressed_tokens if compressed_tokens is not None else [1, 2])
    sampling_params = SamplingParams(max_tokens=4)
    seq_meta = SequenceMetadata(
        request_id="req-0",
        seq_id=1,
        is_prompt=False,
        seq_data=seq_data,
        compressed_seq_data=compressed_seq_data,
        multi_modal_data=None,
        sampling_params=sampling_params,
        block_table=[0],
        seqlen_q=seqlen_q,
        seqlen_k=seqlen_k,
        last_output_token=20,
        last_accepted_token=[],
        last_next_n_token=draft_tokens if draft_tokens is not None else [0],
    )
    args = PrepareArgs()
    args.seq_metadata_list = [seq_meta]
    args.block_size = 16
    args.max_ngram_size = max_ngram_size
    args.engram_compressed_pad_token = -1
    args.image_sentinel = -2
    args.is_prompt = False
    args.max_num_blocks = 4
    args.window_size = 4
    args.swa_block_size = 4
    args.dense_compress_ratios = [1]
    args.sparse_compress_ratios = [1]
    if out is not None:
        args.out = out
    return args


def _make_valid_decode_out_dict(total_q: int = 2, max_num_blocks: int = 4) -> dict[str, object]:
    return {
        "gate_force_random": torch.empty((total_q,), dtype=torch.bool),
        "positions": torch.empty((total_q,), dtype=torch.int32),
        "input_ids": torch.empty((total_q,), dtype=torch.int32),
        "valid_token_mask": torch.empty((total_q,), dtype=torch.bool),
        "positions_c": {"1": torch.empty((total_q,), dtype=torch.int32)},
        "slot_mapping_store_ca": {"1": torch.empty((total_q,), dtype=torch.int32)},
        "slot_mapping_store_swa": torch.empty((total_q,), dtype=torch.int32),
        "state_block_idx": torch.empty((total_q,), dtype=torch.int32),
        "context_lens": torch.empty((total_q,), dtype=torch.int32),
        "block_tables": torch.empty((total_q, max_num_blocks), dtype=torch.int32),
        "klen": {"1": torch.empty((total_q,), dtype=torch.int32)},
        "query_indices": torch.empty((total_q,), dtype=torch.int32),
        "kv_ca_index_offset_len": {"1": torch.empty((total_q, 2), dtype=torch.int32)},
        "kv_swa_index_offset_len": torch.empty((total_q, 2), dtype=torch.int32),
    }


def test_prepare_tensor_input_rejects_non_contiguous_and_cuda_out() -> None:
    from deepinfer._C.engine import set_engram_lookup_table

    total_q = 2

    # 1. Strided (non-contiguous) 1D CPU out tensor must be rejected fail-closed.
    strided_out = {
        "gate_force_random": torch.zeros(total_q * 2, dtype=torch.bool)[::2],
    }
    assert not strided_out["gate_force_random"].is_contiguous()
    with pytest.raises(RuntimeError, match="contiguous"):
        prepare_decode_v4(_make_decode_prepare_args(out=strided_out))

    # 2. Transposed (non-contiguous) 2D CPU out tensor must be rejected fail-closed.
    transposed_ngram = torch.zeros((3, total_q), dtype=torch.int32).t()
    assert not transposed_ngram.is_contiguous()
    transposed_out = {
        "gate_force_random": torch.zeros(total_q, dtype=torch.bool),
        "positions": torch.zeros(total_q, dtype=torch.int32),
        "input_ids": torch.zeros(total_q, dtype=torch.int32),
        "ngram_token_ids": transposed_ngram,
    }
    with pytest.raises(RuntimeError, match="contiguous"):
        prepare_decode_v4(_make_decode_prepare_args(out=transposed_out, max_ngram_size=3))

    # 3. Non-CPU out tensor (CUDA when available, plus meta device) must be rejected fail-closed.
    non_cpu_devices = ["meta"]
    if torch.cuda.is_available():
        non_cpu_devices.insert(0, "cuda")
    for device in non_cpu_devices:
        non_cpu_out = {
            "gate_force_random": torch.empty(total_q, dtype=torch.bool, device=device),
        }
        with pytest.raises(RuntimeError, match="CPU"):
            prepare_decode_v4(_make_decode_prepare_args(out=non_cpu_out))

    # 4. fill_engram_row must fail closed on out-of-bounds lookup_table or draft token indices.
    try:
        set_engram_lookup_table([10, 20])
        with pytest.raises(RuntimeError, match="lookup_table"):
            prepare_decode_v4(
                _make_decode_prepare_args(out=None, max_ngram_size=2, draft_tokens=[99]),
            )
        with pytest.raises(RuntimeError, match="lookup_table"):
            prepare_decode_v4(
                _make_decode_prepare_args(out=None, max_ngram_size=2, draft_tokens=[-1]),
            )
        with pytest.raises(RuntimeError, match="draft token"):
            prepare_decode_v4(
                _make_decode_prepare_args(
                    out=None,
                    max_ngram_size=2,
                    compressed_tokens=[1],
                    draft_tokens=[0],
                ),
            )
    finally:
        set_engram_lookup_table([])

    # 5. Valid contiguous CPU out dict succeeds.
    valid_out = _make_valid_decode_out_dict(total_q=total_q)
    result = prepare_decode_v4(_make_decode_prepare_args(out=valid_out, draft_tokens=[40]))
    assert result["positions"].tolist() == [1, 2]
    assert result["input_ids"].tolist() == [20, 40]
