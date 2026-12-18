# PyInstaller build recipe for Sentinel IDS.
#
#   pip install -r requirements.txt
#   pyinstaller sentinel_ids.spec
#
# The finished app is written to dist/: SentinelIDS.exe on Windows,
# SentinelIDS.app on macOS, SentinelIDS on Linux.

import sys

IS_MAC = sys.platform == "darwin"

a = Analysis(
    ["main.py"],
    pathex=[],
    binaries=[],
    datas=[
        ("sample_logs/*.csv", "sample_logs"),
        ("assets/icon.png", "assets"),
    ],
    hiddenimports=[],
    hookspath=[],
    runtime_hooks=[],
    excludes=["pytest", "PyInstaller"],
    noarchive=False,
)
pyz = PYZ(a.pure)

if IS_MAC:
    # macOS: a one-folder build wrapped in a .app bundle.
    exe = EXE(
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="SentinelIDS",
        debug=False,
        strip=False,
        upx=False,
        console=False,
        icon="assets/icon.icns",
    )
    coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="SentinelIDS")
    app = BUNDLE(
        coll,
        name="SentinelIDS.app",
        icon="assets/icon.icns",
        bundle_identifier="io.github.graysongomes32.sentinelids",
        info_plist={"CFBundleShortVersionString": "1.0.0", "NSHighResolutionCapable": True},
    )
else:
    # Windows and Linux: a single executable file.
    exe = EXE(
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="SentinelIDS",
        debug=False,
        strip=False,
        upx=False,
        console=False,
        icon="assets/icon.ico",
    )
