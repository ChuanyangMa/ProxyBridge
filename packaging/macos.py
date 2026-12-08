"""Mach-O packaging and signature checks for macOS releases."""
import hashlib
import shutil
import struct


def thin_dylib(path, target):
    cpu = {"osx-arm64": 0x0100000C, "osx-x64": 0x01000007}[target]
    data = path.read_bytes()
    header = struct.pack("<II", 0xFEEDFACF, cpu)
    if data.startswith(header):
        return

    # Universal Mach-O files have either 32-bit or 64-bit slice offsets.
    formats = {0xCAFEBABE: ">5I", 0xCAFEBABF: ">IIQQII"}
    magic, count = struct.unpack_from(">II", data)
    if magic in formats:
        entry = struct.Struct(formats[magic])
        table_end = 8 + count * entry.size
        for arch, _, start, size, *_ in entry.iter_unpack(data[8:table_end]):
            if arch != cpu:
                continue
            if start < table_end or start + size > len(data) or size < 32 or not data.startswith(header, start):
                raise ValueError(f"Invalid {target} slice in {path.name}")
            # The SDK may hard-link published files to its package cache.
            thin = path.with_suffix(".thin")
            thin.write_bytes(memoryview(data)[start:start + size])
            shutil.copymode(path, thin)
            thin.replace(path)
            return
    raise ValueError(f"Missing {target} slice in {path.name}")


def managed_payload(path):
    data = path.read_bytes()
    signature = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
    marker = data.index(signature)
    manifest, = struct.unpack_from("<Q", data, marker - 8)
    major, _, count = struct.unpack_from("<III", data, manifest)
    if major != 6 or not 0 < count < 10000:
        raise ValueError("Invalid .NET single-file manifest")

    def skip_string(offset):
        length = 0
        for shift in range(0, 35, 7):
            value = data[offset]
            offset += 1
            length |= (value & 127) << shift
            if value < 128:
                return offset + length
        raise ValueError("Invalid .NET bundle string")

    pos = skip_string(manifest + 12) + 40
    first = manifest
    for _ in range(count):
        offset, size, compressed = struct.unpack_from("<QQQ", data, pos)
        if offset + (compressed or size) > manifest:
            raise ValueError("Invalid .NET bundle entry")
        first = min(first, offset)
        pos = skip_string(pos + 25)
    return hashlib.sha256(memoryview(data)[first:pos]).digest()


def check_signature(app):
    contents = app / "Contents"
    data = (contents / "MacOS/ProxyBridge").read_bytes()
    header, = struct.unpack_from("<I", data)
    if header != 0xFEEDFACF:
        raise ValueError("Expected a 64-bit Mach-O executable")
    pos = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, length = struct.unpack_from("<II", data, pos)
        if cmd == 0x1D:
            break
        pos += length
    else:
        raise ValueError("Missing Mach-O code signature")
    base, = struct.unpack_from("<I", data, pos + 8)
    magic, _, count = struct.unpack_from(">III", data, base)
    if magic != 0xFADE0CC0:
        raise ValueError("Invalid embedded signature")
    for idx in range(count):
        kind, rel = struct.unpack_from(">II", data, base + 12 + idx * 8)
        if kind == 0:
            break
    else:
        raise ValueError("Missing CodeDirectory")
    start = base + rel
    magic, _, _, flags, hashes, _, specials, slots, limit = struct.unpack_from(">9I", data, start)
    size, algorithm, _, exponent = struct.unpack_from("4B", data, start + 36)
    if magic != 0xFADE0C02 or not flags & 2 or algorithm != 2 or size != 32 or not 0 < exponent < 24:
        raise ValueError("Expected an ad-hoc SHA-256 code directory")
    page = 1 << exponent
    if limit != base or slots != (limit + page - 1) // page:
        raise ValueError("Invalid signature coverage")
    view = memoryview(data)
    def verify(index, value):
        offset = start + hashes + index * size
        if hashlib.sha256(value).digest() != view[offset:offset + size]:
            raise ValueError("Invalid code signature hash at slot %d" % index)
    for i in range(slots):
        verify(i, view[i * page:min((i + 1) * page, limit)])
    if specials < 3:
        raise ValueError("Missing sealed bundle metadata")
    verify(-1, (contents / "Info.plist").read_bytes())
    verify(-3, (contents / "_CodeSignature/CodeResources").read_bytes())
