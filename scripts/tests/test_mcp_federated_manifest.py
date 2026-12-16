#!/usr/bin/env python3
"""Testes de contrato do manifesto JSON Schema federado de ferramentas MCP."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "schemas" / "mcp-tools-manifest.schema.json"
CATALOG_PATH = REPO_ROOT / "schemas" / "mcp-tools-catalog.json"
VERIFY_MCP_INDEX = REPO_ROOT / "integrations" / "verify-mcp" / "src" / "index.ts"
PROVENANCE_MCP_LIB = (
    REPO_ROOT
    / "packaging"
    / "core"
    / "crates"
    / "arkhe-provenance-mcp"
    / "src"
    / "lib.rs"
)

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
REPO_RE = re.compile(r"^rafael-arkhe/[a-z0-9-]+$")


class TestMcpFederatedManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))

    def test_schema_and_catalog_structure(self) -> None:
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.catalog["schema_version"], "1.0.0")

        pins = self.catalog["canonical_pins"]
        for crate in ("arkhe-verify-primitives", "arkhe-verify-core", "arkhe-mmr"):
            self.assertIn(crate, pins)
            self.assertRegex(pins[crate]["repo"], REPO_RE)
            self.assertRegex(pins[crate]["rev"], HEX40_RE)

        allowed_transports = set(
            self.schema["$defs"]["mcpServer"]["properties"]["transport"]["enum"]
        )
        allowed_scopes = set(
            self.schema["$defs"]["mcpServer"]["properties"]["authority_scope"]["enum"]
        )
        allowed_algos = set(
            self.schema["$defs"]["mcpServer"]["properties"]["algorithms"]["items"]["enum"]
        )

        seen_binaries: set[str] = set()
        seen_server_ids: set[str] = set()
        for server in self.catalog["servers"]:
            sid = server["server_id"]
            self.assertNotIn(sid, seen_server_ids, f"server_id duplicado: {sid}")
            seen_server_ids.add(sid)

            binary = server["binary"]
            self.assertNotIn(binary, seen_binaries, f"colisão de binário MCP: {binary}")
            seen_binaries.add(binary)

            self.assertRegex(server["repo"], REPO_RE)
            self.assertIn(server["transport"], allowed_transports)
            self.assertIn(server["authority_scope"], allowed_scopes)
            self.assertTrue(server["algorithms"])
            for algo in server["algorithms"]:
                self.assertIn(algo, allowed_algos)

            self.assertTrue(server["tools"])
            for tool in server["tools"]:
                self.assertRegex(tool["name"], TOOL_NAME_RE)
                self.assertGreaterEqual(len(tool["description"]), 10)
                self.assertFalse(tool.get("grants_execution_authority", True))
                self.assertEqual(tool["input_schema"]["type"], "object")
                self.assertEqual(tool["output_schema"]["type"], "object")

    def test_dead_mcp_server_scaffold_removed(self) -> None:
        self.assertFalse(
            (REPO_ROOT / "integrations" / "mcp-server").exists(),
            "scaffold morto integrations/mcp-server deve permanecer removido",
        )

    def test_verify_mcp_matches_federated_contract_and_akg_mmr_v2(self) -> None:
        src = VERIFY_MCP_INDEX.read_text(encoding="utf-8")
        server = next(
            s for s in self.catalog["servers"] if s["server_id"] == "arkhe-chain-verify-mcp"
        )
        declared_tools = {t["name"] for t in server["tools"]}
        self.assertEqual(
            declared_tools,
            {"verify_artifact", "verify_mmr", "verify_c2pa_claim_signature"},
        )
        for name in declared_tools:
            self.assertIn(f'"{name}"', src)
        self.assertIn("AKG-MMR-v2", src)
        self.assertNotIn("MMR v1", src)

    def test_provenance_mcp_matches_federated_contract(self) -> None:
        src = PROVENANCE_MCP_LIB.read_text(encoding="utf-8")
        server = next(
            s for s in self.catalog["servers"] if s["server_id"] == "arkhe-chain-provenance-mcp"
        )
        declared_tools = {t["name"] for t in server["tools"]}
        self.assertEqual(declared_tools, {"verify_receipt"})
        self.assertIn('"verify_receipt"', src)


if __name__ == "__main__":
    unittest.main()
