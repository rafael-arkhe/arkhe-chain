"""Testes de paridade fail-closed entre o URDF 33 DOF versionado e `ActuatorMap::humanoid_33dof()`."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.verify_urdf_parity import (
    DEFAULT_MJCF_PATH,
    DEFAULT_URDF_PATH,
    REPO_ROOT,
    load_actuator_map_from_crate,
    main,
    verify_urdf_mjcf_inertial_parity,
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
        """Verifica que todas as 33 juntas, limites, massas e inércias batem entre URDF, MJCF e `ActuatorMap`."""
        self.assertEqual(
            DEFAULT_URDF_PATH,
            REPO_ROOT / "docs/humanoid/models/humanoid_33dof.urdf",
            "DEFAULT_URDF_PATH deve apontar para o URDF canônico único",
        )
        self.assertTrue(
            DEFAULT_URDF_PATH.is_file(),
            f"modelo URDF canônico ausente em {DEFAULT_URDF_PATH}",
        )
        self.assertTrue(
            DEFAULT_MJCF_PATH.is_file(),
            f"modelo MJCF canônico ausente em {DEFAULT_MJCF_PATH}",
        )
        errors = verify_urdf_parity(
            DEFAULT_URDF_PATH,
            self._actuator_map(),
            mjcf_path=DEFAULT_MJCF_PATH,
        )
        self.assertEqual(
            errors,
            [],
            f"divergências de paridade encontradas entre URDF, MJCF e ActuatorMap: {errors}",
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
        marker = '  <joint name="right_ankle_roll" type="revolute"'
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

    def test_fails_closed_when_mjcf_mass_or_inertia_drifts_from_urdf(self) -> None:
        mjcf_text = DEFAULT_MJCF_PATH.read_text(encoding="utf-8")
        tampered_mjcf = mjcf_text.replace('mass="4.000000"', 'mass="4.750000"', 1)
        self.assertNotEqual(tampered_mjcf, mjcf_text)

        with tempfile.TemporaryDirectory() as tmpdir:
            mutated_mjcf = Path(tmpdir) / "mutated.mjcf"
            mutated_mjcf.write_text(tampered_mjcf, encoding="utf-8")
            errors = verify_urdf_mjcf_inertial_parity(DEFAULT_URDF_PATH, mutated_mjcf)
            self.assertTrue(
                any("base_link" in err and "massa" in err for err in errors),
                f"esperada detecção de deriva de massa em base_link, obtido: {errors}",
            )

    def test_main_rejects_duplicate_keys_and_non_finite_json_in_actuator_map_file(
        self,
    ) -> None:
        """Rejeita fail-closed (AACA/F0.1) chaves duplicadas, colisão NFC, NaN/Infinity e raiz não-objeto."""
        valid_json = json.dumps(self._actuator_map(), allow_nan=False)
        assert valid_json.endswith("}")
        prefix = valid_json[:-1]
        invalid_payloads = {
            "duplicate_keys": f'{prefix}, "extra": 1, "extra": 2}}',
            "nfc_collision": f'{prefix}, "caf\\u00e9": 1, "cafe\\u0301": 2}}',
            "nan_value": f'{prefix}, "extra": NaN}}',
            "infinity_value": f'{prefix}, "extra": Infinity}}',
            "neg_infinity_value": f'{prefix}, "extra": -Infinity}}',
            "non_object_list": "[]",
            "non_object_string": '"base_link"',
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            for case_name, payload in invalid_payloads.items():
                with self.subTest(case=case_name):
                    json_path = Path(tmpdir) / f"{case_name}.json"
                    json_path.write_text(payload, encoding="utf-8")
                    stderr_buf = io.StringIO()
                    with contextlib.redirect_stderr(stderr_buf):
                        exit_code = main(
                            [
                                "--urdf",
                                str(DEFAULT_URDF_PATH),
                                "--actuator-map-json",
                                str(json_path),
                            ]
                        )
                    self.assertEqual(
                        exit_code,
                        1,
                        f"esperado exit=1 para {case_name}, obtido {exit_code}",
                    )
                    self.assertIn(
                        "FAIL_CLOSED:",
                        stderr_buf.getvalue(),
                        f"esperado prefixo FAIL_CLOSED: em stderr para {case_name}, obtido: {stderr_buf.getvalue()!r}",
                    )

    def test_load_actuator_map_rejects_non_object_or_duplicate_keys(self) -> None:
        """Rejeita fail-closed (AACA/F0.1) saída JSON não-objeto, chaves duplicadas, colisão NFC e NaN/Infinity."""
        invalid_payloads = {
            "non_object_list": "[]",
            "duplicate_keys": '{"root_link": "base_link", "root_link": "other_link"}',
            "nfc_collision": '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            "nan_value": '{"root_link": "base_link", "value": NaN}',
            "infinity_value": '{"root_link": "base_link", "value": Infinity}',
            "neg_infinity_value": '{"root_link": "base_link", "value": -Infinity}',
        }
        for case_name, payload in invalid_payloads.items():
            with self.subTest(case=case_name):
                fake_proc = subprocess.CompletedProcess(
                    args=["cargo"],
                    returncode=0,
                    stdout=payload,
                    stderr="",
                )
                with (
                    mock.patch(
                        "scripts.verify_urdf_parity.subprocess.run",
                        return_value=fake_proc,
                    ),
                    self.assertRaises(ValueError) as ctx,
                ):
                    load_actuator_map_from_crate(REPO_ROOT)
                self.assertIn(
                    "FAIL_CLOSED:",
                    str(ctx.exception),
                    f"esperado FAIL_CLOSED: na exceção para {case_name}, obtido: {ctx.exception!r}",
                )


if __name__ == "__main__":
    unittest.main()
