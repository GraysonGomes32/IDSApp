# PyInstaller build recipe for Sentinel IDS.
#
#   pip install -r requirements.txt
#   pyinstaller sentinel_ids.spec
#
# The finished app is written to dist/ (SentinelIDS.exe on Windows,
# SentinelIDS.app on macOS, SentinelIDS on Linux).

import sys

block_cipher = None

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
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="SentinelIDS",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon="assets/icon.ico",
)

if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name="SentinelIDS.app",
        icon="assets/icon.png",
        bundle_identifier="io.github.graysongomes32.sentinelids",
        info_plist={"CFBundleShortVersionString": "1.0.0", "NSHighResolutionCapable": True},
    )
