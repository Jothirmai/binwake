#!/usr/bin/env python3
"""Serve generated, non-executable OCI test fixtures on loopback only."""
import gzip
import hashlib
import io
import json
import pathlib
import struct
import sys
import tarfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

M = "application/vnd.oci.image.manifest.v1+json"
I = "application/vnd.oci.image.index.v1+json"
C = "application/vnd.oci.image.config.v1+json"
L = "application/vnd.oci.image.layer.v1.tar+gzip"
objects = {}
tags = {}

def dump(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()

def descriptor(data, media_type):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    objects[digest] = (data, media_type)
    return {"digest": digest, "mediaType": media_type, "size": len(data)}

def fixture_elf(machine):
    # Minimal structural ELF fixture; never executed.
    b = bytearray(512)
    b[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQ", b, 16, 2, machine, 1, 0x1000, 64)
    struct.pack_into("<HHH", b, 52, 64, 56, 1)
    struct.pack_into("<IIQQQQQ", b, 64, 1, 5, 0, 0x1000, 0, len(b), len(b))
    return bytes(b)

def dynamic_elf(machine, interpreter="", needed="", shared=False):
    b = bytearray(4096)
    b[:512] = fixture_elf(machine)
    if shared:
        struct.pack_into("<H", b, 16, 3)
        struct.pack_into("<Q", b, 24, 0)
    struct.pack_into("<QQ", b, 96, len(b), len(b))
    count = 1
    if interpreter:
        encoded = interpreter.encode() + b"\0"
        struct.pack_into("<IIQQQQQ", b, 120, 3, 4, 256, 0x1100, 0, len(encoded), len(encoded))
        b[256:256+len(encoded)] = encoded
        count += 1
    if needed:
        encoded = needed.encode() + b"\0"
        b[2048:2048+len(encoded)] = encoded
        tags = [(1, 0), (5, 0x1800), (10, len(encoded)), (0, 0)]
    else:
        tags = [(0, 0)]
    for i, (tag, value) in enumerate(tags):
        struct.pack_into("<QQ", b, 512+i*16, tag, value)
    struct.pack_into("<IIQQQQQ", b, 64+count*56, 2, 4, 512, 0x1200, 0, len(tags)*16, len(tags)*16)
    struct.pack_into("<H", b, 56, count+1)
    return bytes(b)

def image(arch, machine, startup=True, files=None):
    if files is None:
        files = [("app", fixture_elf(machine), 0o755)]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, payload, mode in files:
            entry = tarfile.TarInfo(name)
            entry.mode = mode
            entry.size = len(payload)
            tar.addfile(entry, io.BytesIO(payload))
    raw = buf.getvalue()
    layer = descriptor(gzip.compress(raw, mtime=0), L)
    config = descriptor(dump({
        "os": "linux", "architecture": arch,
        "config": {"Entrypoint": ["/app"]} if startup else {},
        "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(raw).hexdigest()]},
    }), C)
    result = descriptor(dump({"schemaVersion": 2, "mediaType": M,
                              "config": config, "layers": [layer]}), M)
    result["platform"] = {"os": "linux", "architecture": arch}
    return result

good = image("amd64", 62)
bad = image("arm64", 62)
unknown = image("amd64", 62, False)
multi = descriptor(dump({"schemaVersion": 2, "mediaType": I, "manifests": [good, bad]}), I)
for name, desc in [("pass", good), ("fail", bad), ("inconclusive", unknown), ("multi", multi)]:
    tags[name] = desc["digest"]

loader = "/lib64/ld-linux-x86-64.so.2"
dependency_files = [
    ("app", dynamic_elf(62, loader, "/lib/libfixture.so"), 0o755),
    (loader.lstrip("/"), fixture_elf(62), 0o755),
]
for name, files in [
    ("dependencies-pass", dependency_files + [("lib/libfixture.so", dynamic_elf(62, shared=True), 0o644)]),
    ("dependencies-fail", dependency_files),
]:
    tags[name] = image("amd64", 62, files=files)["digest"]

for tag, machine in [("shell-pass",62),("shell-fail",183)]:
    tags[tag] = image("amd64",62,files=[
        ("app",b"#!/bin/sh\nset -e\nexec /server\n",0o755),
        ("bin/sh",fixture_elf(62),0o755),
        ("server",fixture_elf(machine),0o755),
    ])["digest"]

class Handler(BaseHTTPRequestHandler):
    def serve(self, head=False):
        path = self.path
        if path == "/v2/":
            data, media = b"", "application/json"
            digest = None
        elif path.startswith("/v2/fixture/image/manifests/") or path.startswith("/v2/fixture/image/blobs/"):
            leaf = path.rsplit("/", 1)[-1]
            digest = tags.get(leaf, leaf)
            if digest not in objects:
                self.send_error(404)
                return
            data, media = objects[digest]
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Docker-Distribution-API-Version", "registry/2.0")
        if digest:
            self.send_header("Docker-Content-Digest", digest)
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def do_GET(self):
        self.serve()
    def do_HEAD(self):
        self.serve(True)
    def do_POST(self):
        self.send_error(405)
    do_PUT = do_DELETE = do_PATCH = do_POST

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke-registry.py ADDRESS_FILE")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        path = pathlib.Path(sys.argv[1])
        path.write_text(f"127.0.0.1:{server.server_port}/fixture/image\n")
        server.serve_forever()
