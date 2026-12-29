#!/usr/bin/env python3
# Export a local fixture image as an OCI layout archive for integration tests.
import hashlib,io,json,sys,tarfile,urllib.request
ref=sys.argv[1]
host,repo=ref.split('/',1)
def fetch(route):
    with urllib.request.urlopen(f"http://{host}/v2/{repo}/{route}") as r:
        return r.read()
manifest=fetch("manifests/pass")
m=json.loads(manifest)
md=hashlib.sha256(manifest).hexdigest()
def add(t,path,data):
    h=tarfile.TarInfo(path);h.size=len(data);h.mode=0o600;t.addfile(h,io.BytesIO(data))
with tarfile.open(sys.argv[2],"w") as t:
    add(t,"oci-layout",b'{"imageLayoutVersion":"1.0.0"}')
    add(t,"index.json",json.dumps({"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:"+md,"size":len(manifest),"mediaType":m["mediaType"],"platform":{"architecture":"amd64","os":"linux"}}]}).encode())
    add(t,"blobs/sha256/"+md,manifest)
    for d in [m["config"],*m["layers"]]:
        blob=fetch("blobs/"+d["digest"])
        assert hashlib.sha256(blob).hexdigest()==d["digest"][7:]
        add(t,"blobs/sha256/"+d["digest"][7:],blob)
