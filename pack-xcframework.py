"""Packs the compiled engine as VantakeyCore.xcframework, without needing Xcode."""
import pathlib, plistlib, shutil, struct, sys

built, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
root = pathlib.Path(__file__).resolve().parent
LIB = "libvantakey_core.a"
MODULE = 'module VantakeyCore {\n    header "vantakey.h"\n    export *\n}\n'


def lib(target):
    return (built / target / "release" / LIB).read_bytes()


def fat(slices):
    """The same layout that Apple's `lipo` writes: a big-endian table, then each library."""
    align, offset, table, body = 14, 0, b"", b""
    offset = 8 + 20 * len(slices)
    for cpu, sub, data in slices:
        pad = -offset % (1 << align)
        body += b"\0" * pad + data
        offset += pad
        table += struct.pack(">5I", cpu, sub, offset, len(data), align)
        offset += len(data)
    return struct.pack(">2I", 0xCAFEBABE, len(slices)) + table + body


ARM64, X86_64 = (0x0100000C, 0), (0x01000007, 3)
parts = {
    "ios-arm64": (lib("aarch64-apple-ios"), ["arm64"], None),
    "ios-arm64_x86_64-simulator": (
        fat([(*X86_64, lib("x86_64-apple-ios")), (*ARM64, lib("aarch64-apple-ios-sim"))]),
        ["arm64", "x86_64"],
        "simulator",
    ),
}
if out.exists():
    shutil.rmtree(out)
entries = []
for name, (data, archs, variant) in parts.items():
    headers = out / name / "Headers"
    headers.mkdir(parents=True)
    (out / name / LIB).write_bytes(data)
    shutil.copy(root / "core/include/vantakey.h", headers)
    (headers / "module.modulemap").write_text(MODULE)
    entry = {
        "BinaryPath": LIB,
        "HeadersPath": "Headers",
        "LibraryIdentifier": name,
        "LibraryPath": LIB,
        "SupportedArchitectures": archs,
        "SupportedPlatform": "ios",
    }
    if variant:
        entry["SupportedPlatformVariant"] = variant
    entries.append(entry)
with open(out / "Info.plist", "wb") as f:
    plistlib.dump(
        {
            "AvailableLibraries": entries,
            "CFBundlePackageType": "XFWK",
            "XCFrameworkFormatVersion": "1.0",
        },
        f,
    )
print("packed", out)
