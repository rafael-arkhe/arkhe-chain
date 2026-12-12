#!/usr/bin/env python3
"""
Execução de modelo em GPU via llama.cpp/CUDA e gravação dos artefatos
(input.json, output.json, metadata.json) para posterior selagem de recibo AFiR.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(
        description="Executa inferência com llama.cpp CUDA e prepara transcrição para recibo AFiR."
    )
    parser.add_argument("--runtime", required=True, help="Caminho do binário llama-completion")
    parser.add_argument("--cuda-libs", required=True, help="Diretório das bibliotecas CUDA do release")
    parser.add_argument("--model", required=True, help="Caminho do arquivo GGUF do modelo")
    parser.add_argument("--run-dir", required=True, help="Diretório onde gravar a transcrição da execução")
    parser.add_argument("--prompt", default="Once upon a time in Arkhe,", help="Prompt para inferência")
    parser.add_argument("--n-predict", type=int, default=64, help="Número de tokens a gerar")
    args = parser.parse_args()

    os.makedirs(args.run_dir, exist_ok=True)

    input_data = {
        "prompt": args.prompt,
        "n_predict": args.n_predict,
        "model_path": os.path.abspath(args.model),
        "timestamp": int(time.time()),
    }
    input_file = os.path.join(args.run_dir, "input.json")
    with open(input_file, "w", encoding="utf-8") as f:
        json.dump(input_data, f, indent=2)

    env = os.environ.copy()
    ld_path = env.get("LD_LIBRARY_PATH", "")
    cuda_path = os.path.abspath(args.cuda_libs)
    env["LD_LIBRARY_PATH"] = f"{cuda_path}:{ld_path}" if ld_path else cuda_path

    cmd = [
        args.runtime,
        "-m", args.model,
        "-p", args.prompt,
        "-n", str(args.n_predict),
        "-ngl", "99",  # Offload de todas as camadas para GPU
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.CalledProcessError as e:
        sys.stderr.write(f"Erro na execução do runtime: {e}\n{e.stderr}\n")
        sys.exit(e.returncode)

    # Validar se o runtime reportou offload de camadas em CUDA
    cuda_offloaded = ("CUDA" in stderr or "cuda" in stderr or "cuBLAS" in stderr or "GPU offload" in stderr)

    output_data = {
        "text": stdout,
        "cuda_offload_detected": cuda_offloaded,
        "runtime_stderr_sample": stderr[-1000:] if len(stderr) > 1000 else stderr,
    }
    output_file = os.path.join(args.run_dir, "output.json")
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2)

    # Calcular hash BLAKE3 ou SHA256 do arquivo GGUF
    with open(args.model, "rb") as f:
        model_sha256 = hashlib.sha256(f.read()).hexdigest()

    meta = {
        "runtime": os.path.abspath(args.runtime),
        "model_sha256": model_sha256,
        "input_file": os.path.abspath(input_file),
        "output_file": os.path.abspath(output_file),
        "cuda_libs": cuda_path,
        "timestamp": int(time.time()),
    }
    with open(os.path.join(args.run_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    print(json.dumps({
        "status": "COMPLETED",
        "run_dir": os.path.abspath(args.run_dir),
        "cuda_offload_detected": cuda_offloaded,
        "model_sha256": model_sha256,
    }))


if __name__ == "__main__":
    main()
