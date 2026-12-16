#!/usr/bin/env python3
"""Gera stubs Python (`grpcio`) a partir da fonte única `federation.proto`."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_PROTO_ROOT = (
    Path(__file__).resolve().parents[1] / "integration" / "arkhe-federation-proto" / "proto"
)
DEFAULT_PROTO_FILE = "arkhe/federation/v1/federation.proto"


def generate_stubs(proto_root: Path, out_dir: Path) -> list[Path]:
    proto_path = proto_root / DEFAULT_PROTO_FILE
    if not proto_path.is_file():
        raise FileNotFoundError(f"Arquivo .proto canônico não encontrado: {proto_path}")

    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        "-m",
        "grpc_tools.protoc",
        f"-I{proto_root}",
        f"--python_out={out_dir}",
        f"--grpc_python_out={out_dir}",
        str(proto_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"grpc_tools.protoc falhou (exit {proc.returncode}): {proc.stderr.strip()}"
        )

    # Garante __init__.py nos subpacotes gerados para importação relativa limpa.
    pkg_parts = ["arkhe", "federation", "v1"]
    current = out_dir
    (current / "__init__.py").touch(exist_ok=True)
    for part in pkg_parts:
        current = current / part
        current.mkdir(parents=True, exist_ok=True)
        (current / "__init__.py").touch(exist_ok=True)

    grpc_file = current / "federation_pb2_grpc.py"
    pb2_file = current / "federation_pb2.py"
    if grpc_file.is_file():
        content = grpc_file.read_text(encoding="utf-8")
        # Converte import absoluto gerado pelo protoc em import relativo seguro.
        patched = re.sub(
            r"from arkhe\.federation\.v1 import federation_pb2 as",
            "from . import federation_pb2 as",
            content,
        )
        grpc_file.write_text(patched, encoding="utf-8")

    return [pb2_file, grpc_file]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gera stubs Python grpcio a partir do federation.proto canônico."
    )
    parser.add_argument(
        "--proto-root",
        type=Path,
        default=DEFAULT_PROTO_ROOT,
        help="Diretório raiz contendo arkhe/federation/v1/federation.proto",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Diretório de saída para os módulos Python gerados",
    )
    args = parser.parse_args()
    generated = generate_stubs(args.proto_root, args.out_dir)
    for path in generated:
        print(f"generated: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
