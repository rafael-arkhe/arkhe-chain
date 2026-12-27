"""Testes de paridade fail-closed entre o URDF 33 DOF versionado e `ActuatorMap::humanoid_33dof()`."""

from __future__ import annotations

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.verify_urdf_parity import (
    DEFAULT_URDF_PATH,
    REPO_ROOT,
    load_actuator_map_from_crate,
    main,
    verify_urdf_parity,
)


class TestUrdfParity(unittest.TestCase):
    _cached_actuator_map: dict[str, object] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._cached_actuator_map = load_actuator_map_from_crate(REPO_ROOT)

    def _actuator_map(self) -> dict[str, object]:
        assert self._cached_actuator_map is not None
        return copy.deepcopy(self._cached_actuator_map)

    def test_33dof_urdf_matches_actuator_map_limits(self) -> None:
        """Verifica que todas as 33 juntas e limites no URDF batem com `ActuatorMap::humanoid_33dof()`."""
        self.assertTrue(
            DEFAULT_URDF_PATH.is_file(),
            f"modelo URDF canônico ausente em {DEFAULT_URDF_PATH}",
        )
        errors = verify_urdf_parity(DEFAULT_URDF_PATH, self._actuator_map())
        self.assertEqual(
            errors,
            [],
            f"divergências de paridade encontradas entre URDF e ActuatorMap: {errors}",
        )

    def test_fails_closed_when_urdf_file_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_path = Path(tmpdir) / "inexistente.urdf"
            errors = verify_urdf_parity(missing_path, self._actuator_map())
            self.assertTrue(errors, "deve falhar quando o arquivo URDF está ausente")

    def test_fails_closed_when_joint_limit_drifts(self) -> None:
        tampered_map = self._actuator_map()
        joints = tampered_map["joints"]
        assert isinstance(joints, list)
        joints[0]["limits"]["max_torque_nm"] += 1.0

        errors = verify_urdf_parity(DEFAULT_URDF_PATH, tampered_map)
        self.assertTrue(
            any("effort" in err and "torso_yaw" in err for err in errors),
            f"esperada falha de deriva de torque em torso_yaw, obtido: {errors}",
        )

    def test_fails_closed_when_joint_is_removed_from_urdf(self) -> None:
        urdf_text = DEFAULT_URDF_PATH.read_text(encoding="utf-8")
        marker = '  <joint name="right_ankle_roll" type="revolute">'
        start = urdf_text.index(marker)
        end = urdf_text.index("  </joint>", start) + len("  </joint>\n")
        mutated = urdf_text[:start] + urdf_text[end:]

        with tempfile.TemporaryDirectory() as tmpdir:
            mutated_path = Path(tmpdir) / "mutated.urdf"
            mutated_path.write_text(mutated, encoding="utf-8")
            errors = verify_urdf_parity(mutated_path, self._actuator_map())
            self.assertTrue(
                any("right_ankle_roll" in err for err in errors),
                f"esperada detecção de junta removida, obtido: {errors}",
            )

    def test_load_actuator_map_from_crate_rejects_non_strict_json(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão NFC, NaN/Infinity e raiz não-objeto."""
        invalid_payloads = (
            ("duplicate_key", '{"root_link": "base_link", "root_link": "base_link", "joints": []}'),
            ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", '{"root_link": "base_link", "extra": NaN, "joints": []}'),
            ("infinity_constant", '{"root_link": "base_link", "extra": Infinity, "joints": []}'),
            (
                "neg_infinity_constant",
                '{"root_link": "base_link", "extra": -Infinity, "joints": []}',
            ),
            ("non_object_root", "[1, 2, 3]"),
        )
        for label, payload in invalid_payloads:
            with self.subTest(case=label):
                fake_proc = subprocess.CompletedProcess(
                    args=["cargo"],
                    returncode=0,
                    stdout=payload,
                    stderr="",
                )
                with mock.patch(
                    "scripts.verify_urdf_parity.subprocess.run", return_value=fake_proc
                ):
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        load_actuator_map_from_crate(REPO_ROOT)

    def test_main_actuator_map_json_rejects_non_strict_json(self) -> None:
        """Rejeita fail-closed manifesto `--actuator-map-json` com chaves duplicadas, NaN/Infinity ou raiz não-objeto."""
        valid_json = json.dumps(self._actuator_map(), allow_nan=False)
        assert valid_json.startswith("{") and valid_json.endswith("}")
        body = valid_json[1:-1]

        invalid_payloads = (
            ("duplicate_key", f'{{"root_link": "base_link", {body}}}'),
            ("nfc_collision", f'{{"caf\\u00e9": 1, "cafe\\u0301": 2, {body}}}'),
            ("nan_constant", f'{{"extra": NaN, {body}}}'),
            ("infinity_constant", f'{{"extra": Infinity, {body}}}'),
            ("neg_infinity_constant", f'{{"extra": -Infinity, {body}}}'),
            ("non_object_root", "[1, 2, 3]"),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            for label, payload in invalid_payloads:
                with self.subTest(case=label):
                    manifest_path = Path(tmpdir) / f"{label}.json"
                    manifest_path.write_text(payload, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        main(
                            [
                                "--urdf",
                                str(DEFAULT_URDF_PATH),
                                "--actuator-map-json",
                                str(manifest_path),
                            ]
                        )


if __name__ == "__main__":
    unittest.main()
