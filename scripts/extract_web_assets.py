#!/usr/bin/env python3
"""Extract embedded web assets from src/embedded_web_data.h into rust/assets/
and generate rust/src/embedded_web_data.rs with include_bytes! tables."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # rust/
SRC_HEADER = os.path.join(ROOT, "..", "src", "embedded_web_data.h")
OUT_DIR = os.path.join(ROOT, "assets")
OUT_RS = os.path.join(ROOT, "src", "embedded_web_data.rs")

with open(SRC_HEADER, "r", encoding="utf-8") as f:
    header = f.read()

# Parse byte arrays: name -> bytes
arrays = {}
for m in re.finditer(
    r"static const uint8_t (data__\w+)\[\]\s*=\s*\{(.*?)\};", header, re.S
):
    name = m.group(1)
    body = m.group(2)
    # strip comments
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    values = [int(v) for v in re.findall(r"\d+", body)]
    arrays[name] = bytes(values)

# Parse the manifest table entries
# {"/assets/icon-192.png", "image/png", "etag-or-NULL", data__x, sizeof(data__x), gzip_bool, has_hash_bool}
entries = []
table = header[header.index("static const embedded_file_t embedded_files[] = {") :]
for m in re.finditer(
    r'\{\s*(".*?")\s*,\s*(".*?")\s*,\s*(NULL|"[0-9a-f]+")\s*,\s*(data__\w+)\s*,\s*sizeof\(data__\w+\)\s*,\s*(true|false)\s*,\s*(true|false)\s*\}',
    table,
    re.S,
):
    path = m.group(1).strip('"')
    mime = m.group(2).strip('"')
    etag = None if m.group(3) == "NULL" else m.group(3).strip('"')
    data_name = m.group(4)
    gzip_encoded = m.group(5) == "true"
    has_hash = m.group(6) == "true"
    entries.append((path, mime, etag, data_name, gzip_encoded, has_hash))

missing = [e for e in entries if e[3] not in arrays]
if missing:
    print("MISSING ARRAYS:", [e[3] for e in missing])
    sys.exit(1)

os.makedirs(OUT_DIR, exist_ok=True)

rs_parts = [
    "// Generated from src/embedded_web_data.h by scripts/extract_web_assets.py — do not edit.",
    "",
    "pub struct EmbeddedFile {",
    "    pub path: &'static str,",
    "    pub mime_type: &'static str,",
    "    pub etag: Option<&'static str>,",
    "    pub data: &'static [u8],",
    "    pub gzip_encoded: bool,",
    "    pub has_hash: bool,",
    "}",
    "",
]

lines = []
for i, (path, mime, etag, data_name, gzip_encoded, has_hash) in enumerate(entries):
    # File name: /assets/icon-192.png -> assets_icon-192.png
    fname = path.lstrip("/").replace("/", "_")
    fpath = os.path.join(OUT_DIR, fname)
    with open(fpath, "wb") as f:
        f.write(arrays[data_name])
    const_name = re.sub(r"[^A-Za-z0-9]", "_", path.strip("/"))
    etag_lit = f'Some("{etag}")' if etag else "None"
    rs_parts.append(
        f'static DATA_{const_name}: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/{fname}"));'
    )
    lines.append(
        f'    EmbeddedFile {{ path: {json.dumps(path)}, mime_type: {json.dumps(mime)}, etag: {etag_lit}, data: DATA_{const_name}, gzip_encoded: {str(gzip_encoded).lower()}, has_hash: {str(has_hash).lower()} }},'
    )

rs_parts.append("")
rs_parts.append("pub static EMBEDDED_FILES: &[EmbeddedFile] = &[")
rs_parts.extend(lines)
rs_parts.append("];")
rs_parts.append("")

with open(OUT_RS, "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(rs_parts))

print(f"Extracted {len(entries)} files to {OUT_DIR}")
for path, mime, etag, data_name, gzip_encoded, has_hash in entries:
    size = len(arrays[data_name])
    print(f"  {path}  mime={mime} etag={'yes' if etag else 'no'} gzip={gzip_encoded} hash={has_hash} size={size}")
