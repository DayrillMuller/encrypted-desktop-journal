"""Cross-platform PyInstaller build & release packaging script.

Usage:
    python build.py           # Recommended --onedir windowed build (fast startup)
    python build.py --onefile # Optional single-file windowed executable

Produces a versioned release archive in ``release/`` named:
    ``EncryptedJournal-v<version>-<platform>-<arch>.zip``
"""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from journal_app import __version__

APP_NAME = "EncryptedJournal"
PROJECT_ROOT = Path(__file__).resolve().parent
DIST_DIR = PROJECT_ROOT / "dist"
BUILD_DIR = PROJECT_ROOT / "build"
RELEASE_DIR = PROJECT_ROOT / "release"
ENTRYPOINT = PROJECT_ROOT / "main.py"


def detect_platform_tag() -> str:
    """Return a clean lowercase platform label for release archive filenames."""
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def detect_arch_tag() -> str:
    """Return a normalized CPU architecture label (e.g. ``x86_64``, ``arm64``)."""
    machine = platform.machine().lower()
    if machine in ("amd64", "x86_64"):
        return "x86_64"
    if machine in ("arm64", "aarch64"):
        return "arm64"
    return machine or "unknown"


def locate_built_artifact(onefile: bool) -> Path:
    """Locate the PyInstaller output directory or executable inside ``dist/``."""
    candidates: list[Path] = []
    if sys.platform == "darwin":
        candidates.append(DIST_DIR / f"{APP_NAME}.app")
    if onefile:
        if sys.platform.startswith("win"):
            candidates.append(DIST_DIR / f"{APP_NAME}.exe")
        candidates.append(DIST_DIR / APP_NAME)
    else:
        candidates.append(DIST_DIR / APP_NAME)

    for candidate in candidates:
        if candidate.exists():
            return candidate

    raise FileNotFoundError(
        f"Expected PyInstaller output not found in {DIST_DIR}. "
        f"Checked: {[c.name for c in candidates]}"
    )


def build_pyinstaller_bundle(onefile: bool) -> Path:
    """Invoke PyInstaller via subprocess and return the built artifact path."""
    mode_flag = "--onefile" if onefile else "--onedir"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        mode_flag,
        "--windowed",
        "--name",
        APP_NAME,
        # Bundle CustomTkinter JSON theme definitions, fonts, and assets.
        "--collect-all",
        "customtkinter",
        str(ENTRYPOINT),
    ]

    print(f"Building {APP_NAME} v{__version__} ({mode_flag}, windowed)...")
    print("Command:", " ".join(cmd))
    subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)
    return locate_built_artifact(onefile=onefile)


def package_release_archive(artifact: Path) -> Path:
    """Package the built bundle/binary into ``release/EncryptedJournal-v<ver>-<os>-<arch>.zip``."""
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    platform_tag = detect_platform_tag()
    arch_tag = detect_arch_tag()
    archive_stem = RELEASE_DIR / f"{APP_NAME}-v{__version__}-{platform_tag}-{arch_tag}"

    # Remove any previous archive with the exact same name before creating a fresh one.
    existing_zip = archive_stem.with_suffix(".zip")
    if existing_zip.exists():
        existing_zip.unlink()

    if artifact.is_dir():
        created = shutil.make_archive(
            base_name=str(archive_stem),
            format="zip",
            root_dir=str(artifact.parent),
            base_dir=artifact.name,
        )
    else:
        # Stage single-file binaries in a clean directory so shutil.make_archive
        # zips the executable cleanly at the archive root.
        stage_dir = BUILD_DIR / "release_stage"
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        stage_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(artifact, stage_dir / artifact.name)
        try:
            created = shutil.make_archive(
                base_name=str(archive_stem),
                format="zip",
                root_dir=str(stage_dir),
                base_dir=".",
            )
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)

    return Path(created)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=f"Build and package {APP_NAME} with PyInstaller."
    )
    parser.add_argument(
        "--onefile",
        action="store_true",
        help="Build a single-file executable instead of the default --onedir bundle.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    artifact = build_pyinstaller_bundle(onefile=args.onefile)
    archive_path = package_release_archive(artifact)
    size_mb = archive_path.stat().st_size / (1024 * 1024)
    print(f"\nRelease archive created: {archive_path} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
