"""Publish self-contained ProxyBridge desktop applications."""
import argparse
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from macos import check_signature, managed_payload, thin_dylib

PROJECT = Path(__file__).resolve().parents[1]
PROJECT_FILE = PROJECT / "ProxyBridge.csproj"
TARGETS = ("win-x64", "osx-arm64", "osx-x64")


def zip_bundle(app, archive):
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as output:
        for path in sorted(app.rglob("*")):
            if path.is_dir():
                continue
            info = zipfile.ZipInfo(path.relative_to(app.parent).as_posix())
            native = path.name == "ProxyBridge" or path.suffix in (".dylib", ".so")
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | (0o755 if native else 0o644)) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with path.open("rb") as src, output.open(info, "w") as dst:
                shutil.copyfileobj(src, dst)


def create_dmg(app, image):
    with tempfile.TemporaryDirectory(dir=image.parent) as temp:
        contents = Path(temp)
        shutil.copytree(app, contents / app.name, symlinks=True)
        (contents / "Applications").symlink_to("/Applications", target_is_directory=True)
        subprocess.run(["/usr/bin/hdiutil", "create", "-volname", "ProxyBridge",
                        "-srcfolder", str(contents), "-fs", "HFS+", "-format", "UDZO",
                        "-nospotlight", str(image)], check=True)


def sign_bundle(app, signer):
    executable_dir = app / "Contents/MacOS"
    before = managed_payload(executable_dir / "ProxyBridge")
    if Path(signer).stem == "codesign":
        for path in sorted(executable_dir.glob("*.dylib")):
            subprocess.run([signer, "--force", "--sign", "-", "--timestamp=none", str(path)], check=True)
        subprocess.run([signer, "--force", "--sign", "-", "--timestamp=none", str(app)], check=True)
        subprocess.run([signer, "--verify", "--deep", "--strict", str(app)], check=True)
    else:
        subprocess.run([signer, "sign", str(app)], check=True)
    if before != managed_payload(executable_dir / "ProxyBridge"):
        raise ValueError("Signing changed the embedded .NET payload")
    check_signature(app)


def publish(options, target, stage):
    windows = target == "win-x64"
    app = stage / "ProxyBridge.app"
    publish_dir = stage / "windows" if windows else app / "Contents/MacOS"
    args = [options.dotnet, "publish", str(PROJECT_FILE), "-c", "Release",
            "-r", target, "--self-contained", "true", "-o", str(publish_dir),
            f"-p:RuntimeIdentifiers={target}", "-p:DebugType=None", "-p:DebugSymbols=false",
            "-p:PublishSingleFile=true", "-p:EnableCompressionInSingleFile=true"]
    if windows:
        args.append("-p:IncludeNativeLibrariesForSelfExtract=true")
    if options.no_restore:
        args.append("--no-restore")
    subprocess.run(args, check=True)
    if windows:
        result = publish_dir / "ProxyBridge.exe"
    else:
        contents = app / "Contents"
        for library in publish_dir.glob("*.dylib"):
            thin_dylib(library, target)
        resources = contents / "Resources"
        resources.mkdir()
        shutil.copyfile(PROJECT / "LICENSE", resources / "LICENSE")
        shutil.copyfile(PROJECT / "Assets/ProxyBridge.icns", resources / "ProxyBridge.icns")
        shutil.copyfile(PROJECT / "Assets/ThirdPartyNotices.txt", resources / "ThirdPartyNotices.txt")
        version = ET.parse(PROJECT_FILE).findtext("PropertyGroup/Version")
        with (contents / "Info.plist").open("wb") as f:
            plistlib.dump(dict(CFBundleName="ProxyBridge", CFBundleDisplayName="ProxyBridge",
                               CFBundleIdentifier="app.proxybridge.desktop", CFBundleExecutable="ProxyBridge",
                               CFBundleIconFile="ProxyBridge.icns", CFBundlePackageType="APPL",
                               CFBundleShortVersionString=version,
                               CFBundleVersion="1", LSMinimumSystemVersion="14.0",
                               NSHighResolutionCapable=True, NSPrincipalClass="NSApplication"), f)
        sign_bundle(app, options.signer)
        if sys.platform == "darwin":
            architecture = target.split("-", 1)[1]
            result = stage / f"ProxyBridge.macOS-{architecture}.dmg"
            create_dmg(app, result)
        else:
            label = "AppleSilicon" if target == "osx-arm64" else "Intel"
            result = stage / f"ProxyBridge-macOS-{label}.zip"
            zip_bundle(app, result)
    os.replace(result, options.output / result.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--dotnet", default="dotnet")
    parser.add_argument("--signer", default="codesign" if sys.platform == "darwin" else "rcodesign",
                        help="macOS signing tool (codesign or rcodesign)")
    parser.add_argument("--target", action="append", choices=TARGETS)
    parser.add_argument("--no-restore", action="store_true")
    options = parser.parse_args()
    options.output = options.output.resolve()
    options.output.mkdir(parents=True, exist_ok=True)
    for target in options.target or TARGETS:
        with tempfile.TemporaryDirectory(dir=options.output) as temp:
            publish(options, target, Path(temp))
