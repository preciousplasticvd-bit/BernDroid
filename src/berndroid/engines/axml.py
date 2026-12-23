"""Lecture minimale du AndroidManifest.xml binaire (AXML) d'un APK : paquet et versions.

Sert à vérifier un APK **avant** installation, sans aapt. Ne lit que la balise <manifest>.
"""

from __future__ import annotations

import struct
import zipfile

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_ELEMENT = 0x0102
UTF8_FLAG = 0x100
TYPE_STRING, TYPE_INT_DEC, TYPE_INT_HEX = 0x03, 0x10, 0x11


class AxmlError(ValueError):
    pass


def _strings(data: bytes, off: int) -> list[str]:
    _, hsize, _size, count, _styles, flags, start, _ = struct.unpack_from("<HHIIIIII", data, off)
    offsets = struct.unpack_from(f"<{count}I", data, off + hsize)
    base = off + start
    utf8 = bool(flags & UTF8_FLAG)
    out = []
    for o in offsets:
        p = base + o
        if utf8:
            n = data[p]
            p += 2 if n & 0x80 else 1          # longueur en caractères (ignorée)
            n = data[p]
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p + 1]
                p += 2
            else:
                p += 1
            out.append(data[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            out.append(data[p:p + 2 * n].decode("utf-16-le", "replace"))
    return out


def parse_manifest(data: bytes) -> dict:
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != RES_XML:
        raise AxmlError("AndroidManifest.xml binaire attendu")
    off = struct.unpack_from("<H", data, 2)[0]
    strings: list[str] = []
    while off + 8 <= len(data):
        ctype, hsize, size = struct.unpack_from("<HHI", data, off)
        if size < 8:
            break
        if ctype == RES_STRING_POOL:
            strings = _strings(data, off)
        elif ctype == RES_XML_START_ELEMENT:
            name_idx = struct.unpack_from("<I", data, off + 16 + 4)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, off + 16 + 8)
            if strings[name_idx] != "manifest":
                break
            out: dict = {}
            a = off + 16 + attr_start
            for i in range(attr_count):
                _ns, name, raw, _vsize, _r, vtype, vdata = struct.unpack_from("<IIIHBBI", data, a + i * attr_size)
                key = strings[name] if name < len(strings) else ""
                if key not in ("package", "versionCode", "versionName"):
                    continue
                if vtype == TYPE_STRING or raw != 0xFFFFFFFF:
                    out[key] = strings[raw if raw != 0xFFFFFFFF else vdata]
                elif vtype in (TYPE_INT_DEC, TYPE_INT_HEX):
                    out[key] = vdata
            return {"package": out.get("package"), "version_code": out.get("versionCode"),
                    "version_name": out.get("versionName")}
        off += size
    raise AxmlError("balise <manifest> introuvable")


def apk_manifest(path: str) -> dict:
    try:
        with zipfile.ZipFile(path) as z:
            return parse_manifest(z.read("AndroidManifest.xml"))
    except (zipfile.BadZipFile, KeyError) as exc:
        raise AxmlError(f"APK illisible : {exc}") from None
