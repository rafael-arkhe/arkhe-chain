"""Audit the resolved capability closure, independent of dependency aliases."""

from pathlib import Path


def parse_cargo_tree_packages(tree_output: str) -> set[tuple[str, str]]:
    """Parse `(name, version)` pairs from `cargo tree --prefix none --format "{p}"` output."""
    packages: set[tuple[str, str]] = set()
    for line in tree_output.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].startswith("v") and len(parts[1]) > 1:
            packages.add((parts[0], parts[1][1:]))
    return packages


def audit_cognition_graph(metadata, approved, root, active_packages=None):
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    roots = [
        p["id"]
        for p in packages.values()
        if Path(p["manifest_path"]).parent.parent.name == "cognition"
    ]
    root_set = set(roots)
    errors = []
    seen = set()
    pending = list(roots)
    while pending:
        identity = pending.pop()
        if identity in seen:
            continue
        package = packages[identity]
        if (
            active_packages is not None
            and identity not in root_set
            and (package["name"], package["version"]) not in active_packages
        ):
            continue
        seen.add(identity)
        expected = approved.get(package["name"])
        actual = {"version": package["version"], "source": package.get("source")}
        if package.get("source") is None:
            try:
                actual["manifest"] = (
                    Path(package["manifest_path"]).resolve().relative_to(root.resolve()).as_posix()
                )
            except ValueError:
                actual["manifest"] = "OUTSIDE_WORKSPACE"
        allowed = (
            expected if isinstance(expected, list) else ([expected] if expected is not None else [])
        )
        if actual not in allowed:
            errors.append("unapproved cognition dependency: " + package["name"])
        node = nodes[identity]
        if "deps" in node:
            for dep in node["deps"]:
                dep_kinds = dep.get("dep_kinds", [])
                if (
                    identity not in root_set
                    and dep_kinds
                    and all(kind.get("kind") == "dev" for kind in dep_kinds)
                ):
                    continue
                pending.append(dep["pkg"])
        else:
            pending.extend(node["dependencies"])
    return errors
