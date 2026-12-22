#!/usr/bin/env python3
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "THIRD_PARTY_NOTICES"
PREFIXES = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE")


def generate():
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    packages = sorted(
        (package for package in json.loads(result.stdout)["packages"] if package["name"] != "xpn"),
        key=lambda package: (package["name"], package["version"]),
    )
    chunks = [
        "xpn third-party notices\n"
        "=======================\n\n"
        "Generated from Cargo.lock and the license files shipped by each crate.\n"
        "All locked packages are included conservatively, including packages for other targets.\n"
    ]
    missing = []
    for package in packages:
        directory = Path(package["manifest_path"]).parent
        files = sorted(
            (path for path in directory.iterdir()
             if path.is_file() and path.name.upper().startswith(PREFIXES)),
            key=lambda path: path.name,
        )
        upstream_missing = not files
        if upstream_missing and "MIT" in package.get("license", "") and "Apache-2.0" in package.get("license", ""):
            reference = next(
                Path(item["manifest_path"]).parent
                for item in packages if item["name"] == "libc"
            )
            files = sorted(
                path for path in reference.iterdir()
                if path.is_file() and path.name.upper() in {"LICENSE-MIT", "LICENSE-APACHE"}
            )
        elif upstream_missing:
            missing.append(f"{package['name']} {package['version']}")
            continue
        chunks.append(
            "\n" + "=" * 78 + "\n"
            f"{package['name']} {package['version']}\n"
            f"License expression: {package.get('license') or 'unspecified'}\n"
            f"Authors: {', '.join(package.get('authors', []))}\n"
        )
        if upstream_missing:
            chunks.append(
                "The crate does not ship license files. The MIT OR Apache-2.0 branch is selected; "
                "standard texts below are reproduced from libc.\n"
            )
        if package.get("repository"):
            chunks.append(f"Repository: {package['repository']}\n")
        for path in files:
            text = path.read_text(encoding="utf-8")
            chunks.append("\n" + "-" * 78 + f"\nFile: {path.name}\n\n{text}")
            if not text.endswith("\n"):
                chunks.append("\n")
    if missing:
        raise RuntimeError("以下 crate 未随源码提供许可或 NOTICE 文件: " + ", ".join(missing))
    return "".join(chunks)


def main():
    parser = argparse.ArgumentParser(description="生成 xpn 第三方依赖许可通知")
    parser.add_argument("--check", action="store_true", help="仅检查现有通知是否为最新")
    args = parser.parse_args()
    content = generate()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != content:
            raise SystemExit("THIRD_PARTY_NOTICES 已过期，请运行 python3 generate_third_party_notices.py")
        print(f"THIRD_PARTY_NOTICES 最新，共 {content.count('License expression:')} 个依赖条目")
    else:
        OUTPUT.write_text(content, encoding="utf-8")
        print(f"已生成 {OUTPUT}")


if __name__ == "__main__":
    main()
