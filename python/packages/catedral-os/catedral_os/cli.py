"""Unified CLI entrypoint for Catedral OS release profiles."""

from __future__ import annotations

import argparse
import json
import sys

from catedral_os.profiles import PROFILES, get_profile, list_profiles


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="catedral-os",
        description="Unified Catedral OS launcher with explicit release profiles.",
    )
    parser.add_argument(
        "--profile",
        "-p",
        choices=list_profiles(),
        help="Release profile to launch (e.g. v86, v87, v98, v145, v280, v294, v304).",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        help="List all supported Catedral OS release profiles and exit.",
    )
    parser.add_argument(
        "--describe-profile",
        action="store_true",
        help="Print JSON metadata for the selected --profile and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args, remainder = parser.parse_known_args(argv)

    if args.list_profiles:
        for name in list_profiles():
            prof = PROFILES[name]
            print(f"{prof.name:6s}  v{prof.version:6s}  {prof.ledger_id:18s}  {prof.description}")
        return 0

    if not args.profile:
        parser.print_help()
        return 2

    profile = get_profile(args.profile)
    if args.describe_profile:
        print(json.dumps(profile.to_dict(), indent=2, ensure_ascii=False))
        return 0

    if profile.runner is None:
        print(f"Profile {profile.name} has no runnable entrypoint.", file=sys.stderr)
        return 1

    result = profile.runner(remainder)
    return int(result) if isinstance(result, int) else 0


if __name__ == "__main__":
    raise SystemExit(main())
