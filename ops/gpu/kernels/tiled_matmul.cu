// Kernel CUDA Stage 2: multiplicacao matricial 2D em blocos (tiled SGEMM).
// Contrato de saida: arkhe-gpu-kernel-parity/v1 (JSON estrito em stdout).
//
// Invariantes arquiteturais:
//   - Tiling 2D com TILE=32 (dim3 block(32, 32)).
//   - Shared memory com padding +1 (__shared__ float As[32][33], Bs[32][33])
//     para evitar bank conflicts nos 32 bancos de memoria compartilhada.
//   - Leituras globais coalescentes por warp (threadIdx.x percorre colunas contiguas).
//   - __syncthreads() sempre fora de ramos divergentes.
//   - Guarda de borda explicita (row < M && col < N) para dimensoes nao-multiplas de 32.

#include <cuda_runtime.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

constexpr int TILE = 32;
static_assert(TILE == 32, "TILE deve ser 32 para alinhamento de warp e padding [32][33]");

#define CUDA_CHECK(expr)                                                               \
  do {                                                                                 \
    cudaError_t err__ = (expr);                                                        \
    if (err__ != cudaSuccess) {                                                        \
      std::fprintf(stderr, "FAIL: erro CUDA (%s) em %s:%d: %s\n", #expr, __FILE__,     \
                   __LINE__, cudaGetErrorString(err__));                               \
      std::exit(2);                                                                    \
    }                                                                                  \
  } while (0)

__global__ void tiled_matmul_kernel(const float* __restrict__ A,
                                    const float* __restrict__ B,
                                    float* __restrict__ C,
                                    int M,
                                    int N,
                                    int K) {
  __shared__ float As[32][33];
  __shared__ float Bs[32][33];

  const int tx = threadIdx.x;
  const int ty = threadIdx.y;
  const int row = blockIdx.y * TILE + ty;
  const int col = blockIdx.x * TILE + tx;

  float acc = 0.0f;
  const int num_tiles = (K + TILE - 1) / TILE;

  for (int t = 0; t < num_tiles; ++t) {
    const int a_col = t * TILE + tx;
    const int b_row = t * TILE + ty;

    const size_t a_idx =
        static_cast<size_t>(row) * static_cast<size_t>(K) + static_cast<size_t>(a_col);
    const size_t b_idx =
        static_cast<size_t>(b_row) * static_cast<size_t>(N) + static_cast<size_t>(col);
    As[ty][tx] = (row < M && a_col < K) ? A[a_idx] : 0.0f;
    Bs[ty][tx] = (b_row < K && col < N) ? B[b_idx] : 0.0f;

    __syncthreads();

#pragma unroll
    for (int i = 0; i < TILE; ++i) {
      acc += As[ty][i] * Bs[i][tx];
    }

    __syncthreads();
  }

  if (row < M && col < N) {
    const size_t c_idx =
        static_cast<size_t>(row) * static_cast<size_t>(N) + static_cast<size_t>(col);
    C[c_idx] = acc;
  }
}

inline int floor_mod(int a, int b) {
  int r = a % b;
  return r < 0 ? r + b : r;
}

void generate_deterministic_matrices(int M,
                                     int N,
                                     int K,
                                     int seed,
                                     std::vector<float>& A,
                                     std::vector<float>& B) {
  A.resize(static_cast<size_t>(M) * static_cast<size_t>(K));
  B.resize(static_cast<size_t>(K) * static_cast<size_t>(N));
  for (int i = 0; i < M; ++i) {
    for (int p = 0; p < K; ++p) {
      int v = floor_mod(i * 131 + p * 17 + seed, 97) - 48;
      A[static_cast<size_t>(i) * static_cast<size_t>(K) + static_cast<size_t>(p)] =
          static_cast<float>(v) / 32.0f;
    }
  }
  for (int p = 0; p < K; ++p) {
    for (int j = 0; j < N; ++j) {
      int v = floor_mod(p * 53 + j * 29 + seed, 89) - 44;
      B[static_cast<size_t>(p) * static_cast<size_t>(N) + static_cast<size_t>(j)] =
          static_cast<float>(v) / 32.0f;
    }
  }
}

void cpu_reference_matmul(const std::vector<float>& A,
                          const std::vector<float>& B,
                          std::vector<double>& C_ref,
                          int M,
                          int N,
                          int K) {
  C_ref.assign(static_cast<size_t>(M) * static_cast<size_t>(N), 0.0);
  for (int i = 0; i < M; ++i) {
    const size_t row_a = static_cast<size_t>(i) * static_cast<size_t>(K);
    const size_t row_c = static_cast<size_t>(i) * static_cast<size_t>(N);
    for (int p = 0; p < K; ++p) {
      const double a_ip = static_cast<double>(A[row_a + static_cast<size_t>(p)]);
      const size_t row_b = static_cast<size_t>(p) * static_cast<size_t>(N);
      for (int j = 0; j < N; ++j) {
        C_ref[row_c + static_cast<size_t>(j)] +=
            a_ip * static_cast<double>(B[row_b + static_cast<size_t>(j)]);
      }
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  int M = 129;
  int N = 131;
  int K = 67;
  int seed = 42;
  int iters = 10;
  double atol = 1e-3;
  double rtol = 1e-3;

  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--m") == 0 && i + 1 < argc) {
      M = std::atoi(argv[++i]);
    } else if (std::strcmp(argv[i], "--n") == 0 && i + 1 < argc) {
      N = std::atoi(argv[++i]);
    } else if (std::strcmp(argv[i], "--k") == 0 && i + 1 < argc) {
      K = std::atoi(argv[++i]);
    } else if (std::strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
      seed = std::atoi(argv[++i]);
    } else if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
      iters = std::atoi(argv[++i]);
    } else if (std::strcmp(argv[i], "--atol") == 0 && i + 1 < argc) {
      atol = std::atof(argv[++i]);
    } else if (std::strcmp(argv[i], "--rtol") == 0 && i + 1 < argc) {
      rtol = std::atof(argv[++i]);
    } else {
      std::fprintf(stderr, "FAIL: argumento desconhecido ou incompleto: %s\n", argv[i]);
      return 2;
    }
  }

  if (M <= 0 || N <= 0 || K <= 0 || iters <= 0 || !(atol > 0.0) || rtol < 0.0) {
    std::fprintf(stderr, "FAIL: parametros invalidos (M=%d, N=%d, K=%d, iters=%d)\n", M, N, K,
                 iters);
    return 2;
  }

  std::vector<float> h_A;
  std::vector<float> h_B;
  generate_deterministic_matrices(M, N, K, seed, h_A, h_B);
  std::vector<float> h_C(static_cast<size_t>(M) * static_cast<size_t>(N), 0.0f);
  std::vector<double> h_ref;
  cpu_reference_matmul(h_A, h_B, h_ref, M, N, K);

  const size_t bytes_A = h_A.size() * sizeof(float);
  const size_t bytes_B = h_B.size() * sizeof(float);
  const size_t bytes_C = h_C.size() * sizeof(float);

  float* d_A = nullptr;
  float* d_B = nullptr;
  float* d_C = nullptr;
  CUDA_CHECK(cudaMalloc(&d_A, bytes_A));
  CUDA_CHECK(cudaMalloc(&d_B, bytes_B));
  CUDA_CHECK(cudaMalloc(&d_C, bytes_C));

  CUDA_CHECK(cudaMemcpy(d_A, h_A.data(), bytes_A, cudaMemcpyHostToDevice));
  CUDA_CHECK(cudaMemcpy(d_B, h_B.data(), bytes_B, cudaMemcpyHostToDevice));

  const dim3 block(TILE, TILE);
  const dim3 grid((N + TILE - 1) / TILE, (M + TILE - 1) / TILE);

  // Aquecimento (warmup)
  tiled_matmul_kernel<<<grid, block>>>(d_A, d_B, d_C, M, N, K);
  CUDA_CHECK(cudaGetLastError());
  CUDA_CHECK(cudaDeviceSynchronize());

  cudaEvent_t ev_start = nullptr;
  cudaEvent_t ev_stop = nullptr;
  CUDA_CHECK(cudaEventCreate(&ev_start));
  CUDA_CHECK(cudaEventCreate(&ev_stop));

  CUDA_CHECK(cudaEventRecord(ev_start));
  for (int it = 0; it < iters; ++it) {
    tiled_matmul_kernel<<<grid, block>>>(d_A, d_B, d_C, M, N, K);
  }
  CUDA_CHECK(cudaGetLastError());
  CUDA_CHECK(cudaEventRecord(ev_stop));
  CUDA_CHECK(cudaEventSynchronize(ev_stop));

  float total_ms = 0.0f;
  CUDA_CHECK(cudaEventElapsedTime(&total_ms, ev_start, ev_stop));
  const double avg_ms = static_cast<double>(total_ms) / static_cast<double>(iters);
  const double avg_s = avg_ms > 1e-9 ? (avg_ms * 1e-3) : 1e-9;

  CUDA_CHECK(cudaMemcpy(h_C.data(), d_C, bytes_C, cudaMemcpyDeviceToHost));

  CUDA_CHECK(cudaEventDestroy(ev_start));
  CUDA_CHECK(cudaEventDestroy(ev_stop));
  CUDA_CHECK(cudaFree(d_A));
  CUDA_CHECK(cudaFree(d_B));
  CUDA_CHECK(cudaFree(d_C));

  double max_abs_err = 0.0;
  bool all_finite = true;
  bool all_close = true;
  for (size_t idx = 0; idx < h_C.size(); ++idx) {
    const double got = static_cast<double>(h_C[idx]);
    const double ref = h_ref[idx];
    if (!std::isfinite(got) || !std::isfinite(ref)) {
      all_finite = false;
      all_close = false;
      break;
    }
    const double err = std::fabs(got - ref);
    if (err > max_abs_err) {
      max_abs_err = err;
    }
    if (err > atol + rtol * std::fabs(ref)) {
      all_close = false;
    }
  }

  const bool verified = all_finite && all_close && (max_abs_err <= atol);
  const double flops = 2.0 * static_cast<double>(M) * static_cast<double>(N) * static_cast<double>(K);
  const double bytes_moved = static_cast<double>(bytes_A + bytes_B + bytes_C);
  const double tflops = flops / (avg_s * 1e12);
  const double gb_s = bytes_moved / (avg_s * 1e9);
  const int shared_mem_bytes = static_cast<int>(2 * 32 * 33 * sizeof(float));

  if (!std::isfinite(max_abs_err) || !std::isfinite(tflops) || !std::isfinite(gb_s) ||
      !std::isfinite(avg_ms)) {
    std::fprintf(stderr, "FAIL: metrica numerica nao finita detectada\n");
    return 2;
  }

  std::printf(
      "{\n"
      "  \"schema\": \"arkhe-gpu-kernel-parity/v1\",\n"
      "  \"authority\": false,\n"
      "  \"capability_demonstrated\": false,\n"
      "  \"agi_established\": false,\n"
      "  \"backend\": \"cuda\",\n"
      "  \"reference_backend\": \"cpu-ref\",\n"
      "  \"M\": %d,\n"
      "  \"N\": %d,\n"
      "  \"K\": %d,\n"
      "  \"tile_m\": %d,\n"
      "  \"tile_n\": %d,\n"
      "  \"tile_k\": %d,\n"
      "  \"shared_mem_bytes\": %d,\n"
      "  \"atol\": %.10g,\n"
      "  \"rtol\": %.10g,\n"
      "  \"max_abs_err\": %.10g,\n"
      "  \"tflops\": %.8f,\n"
      "  \"gb_s\": %.6f,\n"
      "  \"latency_ms\": %.6f,\n"
      "  \"verified\": %s\n"
      "}\n",
      M, N, K, TILE, TILE, TILE, shared_mem_bytes, atol, rtol, max_abs_err, tflops, gb_s, avg_ms,
      verified ? "true" : "false");

  return verified ? 0 : 2;
}
