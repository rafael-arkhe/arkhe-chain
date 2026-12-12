from collections import Counter
from pathlib import Path
import tomllib
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
CARGO_LOCK = REPO_ROOT / "Cargo.lock"


def find_ambiguous_lockfile_dependencies(lockfile_data: dict) -> list[str]:
    """Return human-readable errors for any ambiguous dependency entries in Cargo.lock.

    Cargo requires dependency strings in `[[package]].dependencies` to include a
    version qualifier (`"<name> <version>"`) whenever `<name>` appears in more
    than one `[[package]]` table (whether due to multiple versions or multiple
    sources), and a source qualifier (`"<name> <version> (<source>)"`) whenever
    multiple `[[package]]` tables share both the same `name` and `version`.
    """
    packages = lockfile_data.get("package", [])
    name_counts = Counter(pkg["name"] for pkg in packages)
    name_version_counts = Counter(
        (pkg["name"], pkg["version"]) for pkg in packages
    )

    errors: list[str] = []
    for pkg in packages:
        pkg_label = f"{pkg['name']} {pkg['version']}"
        for dep in pkg.get("dependencies", []):
            parts = dep.split()
            if not parts:
                errors.append(f"{pkg_label}: empty dependency entry")
                continue

            dep_name = parts[0]
            if name_counts[dep_name] > 1:
                if len(parts) < 2:
                    errors.append(
                        f"{pkg_label}: unqualified dependency {dep!r} "
                        f"(appears {name_counts[dep_name]} times in Cargo.lock)"
                    )
                    continue

                dep_version = parts[1]
                if (
                    name_version_counts[(dep_name, dep_version)] > 1
                    and len(parts) < 3
                ):
                    errors.append(
                        f"{pkg_label}: dependency {dep!r} is missing a source "
                        f"qualifier (appears {name_version_counts[(dep_name, dep_version)]} "
                        f"times with the same version in Cargo.lock)"
                    )

    return errors


class CargoLockIntegrityTests(unittest.TestCase):
    def test_repository_cargo_lock_has_no_ambiguous_dependencies(self):
        lockfile_data = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        self.assertGreater(len(lockfile_data.get("package", [])), 0)
        errors = find_ambiguous_lockfile_dependencies(lockfile_data)
        self.assertEqual(
            errors,
            [],
            f"Found ambiguous Cargo.lock dependency entries:\n" + "\n".join(errors),
        )

    def test_accepts_qualified_multi_version_and_unqualified_single_version_entries(
        self,
    ):
        sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-verify-core"
            version = "0.1.0"
            dependencies = [
             "blake3",
             "const-oid 0.9.6",
             "der 0.7.10",
             "ed25519-dalek 2.2.0",
             "spki 0.7.3",
            ]

            [[package]]
            name = "blake3"
            version = "1.8.2"

            [[package]]
            name = "const-oid"
            version = "0.9.6"

            [[package]]
            name = "const-oid"
            version = "0.10.3"

            [[package]]
            name = "der"
            version = "0.7.10"

            [[package]]
            name = "der"
            version = "0.8.3"

            [[package]]
            name = "ed25519-dalek"
            version = "2.2.0"

            [[package]]
            name = "ed25519-dalek"
            version = "3.0.0"

            [[package]]
            name = "spki"
            version = "0.7.3"

            [[package]]
            name = "spki"
            version = "0.8.1"
            """
        )
        self.assertEqual(find_ambiguous_lockfile_dependencies(sample), [])

    def test_rejects_unqualified_dependency_for_multi_version_package(self):
        sample = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "arkhe-barrier"
            version = "0.1.0"
            dependencies = [
             "blake3",
             "ed25519-dalek",
            ]

            [[package]]
            name = "blake3"
            version = "1.8.2"

            [[package]]
            name = "ed25519-dalek"
            version = "2.2.0"

            [[package]]
            name = "ed25519-dalek"
            version = "3.0.0"
            """
        )
        errors = find_ambiguous_lockfile_dependencies(sample)
        self.assertEqual(len(errors), 1)
        self.assertIn("arkhe-barrier 0.1.0", errors[0])
        self.assertIn("'ed25519-dalek'", errors[0])

    def test_handles_same_package_name_across_different_sources(self):
        unqualified_multi_source = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"

            [[package]]
            name = "shared-crate"
            version = "0.2.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        errors = find_ambiguous_lockfile_dependencies(unqualified_multi_source)
        self.assertEqual(len(errors), 1)
        self.assertIn("shared-crate", errors[0])

        same_version_multi_source_missing_source = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate 0.1.0",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"

            [[package]]
            name = "shared-crate"
            version = "0.1.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        errors = find_ambiguous_lockfile_dependencies(
            same_version_multi_source_missing_source
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("missing a source qualifier", errors[0])

        same_version_multi_source_qualified = tomllib.loads(
            """
            version = 4

            [[package]]
            name = "consumer"
            version = "0.1.0"
            dependencies = [
             "shared-crate 0.1.0 (registry+https://github.com/rust-lang/crates.io-index)",
            ]

            [[package]]
            name = "shared-crate"
            version = "0.1.0"

            [[package]]
            name = "shared-crate"
            version = "0.1.0"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """
        )
        self.assertEqual(
            find_ambiguous_lockfile_dependencies(same_version_multi_source_qualified),
            [],
        )


if __name__ == "__main__":
    unittest.main()
