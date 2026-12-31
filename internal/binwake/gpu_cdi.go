package binwake

import (
 "bytes"
 "encoding/json"
 "fmt"
 "io"
 "os"
 "path"
 "path/filepath"
 "sort"
 "strings"
 "time"

 "go.yaml.in/yaml/v3"
)

// CDI capture is intentionally a read-only, bounded subset of NVIDIA CDI.
// It does not execute hooks or claim to reconstruct the effective OCI spec.
type cdiMount struct {
 HostPath string `yaml:"hostPath"`
 ContainerPath string `yaml:"containerPath"`
 Options []string `yaml:"options"`
 Type string `yaml:"type"`
}
type cdiEdits struct {
 Mounts []cdiMount `yaml:"mounts"`
 Env []string `yaml:"env"`
 Hooks []yaml.Node `yaml:"hooks"`
 DeviceNodes []yaml.Node `yaml:"deviceNodes"`
 AdditionalGIDs []int `yaml:"additionalGIDs"`
 IntelRdt yaml.Node `yaml:"intelRdt"`
}
type cdiDevice struct {
 Name string `yaml:"name"`
 ContainerEdits cdiEdits `yaml:"containerEdits"`
 Annotations map[string]string `yaml:"annotations"`
}
type cdiSpec struct {
 Version string `yaml:"cdiVersion"`
 Kind string `yaml:"kind"`
 Devices []cdiDevice `yaml:"devices"`
 ContainerEdits cdiEdits `yaml:"containerEdits"`
 Annotations map[string]string `yaml:"annotations"`
}
// CDICUDAAlias identifies a declared NVIDIA create-symlinks hook
// pointing at a captured CUDA provider. It is not an observed or applied link.
type CDICUDAAlias struct {
 Destination string `json:"destination"`
 DeclaredSource string `json:"declared_source"`
 SourceSHA256 string `json:"source_sha256"`
}
type CDICaptureReport struct {
 Status Status `json:"status"`
 Scope string `json:"scope"`
 Complete bool `json:"complete"`
 Digest string `json:"cdi_digest"`
 Devices []string `json:"devices"`
 Mounts int `json:"captured_mounts"`
 CapturedBytes int64 `json:"captured_bytes"`
 SpecVersion string `json:"cdi_version,omitempty"`
 DeclaredMounts int `json:"declared_mounts"`
 DeclaredHooks int `json:"declared_hooks"`
 DeclaredCUDAAliases []CDICUDAAlias `json:"declared_cuda_aliases,omitempty"`
 Findings []string `json:"findings"`
}
func cdiPath(p string) bool {
 return len(p) <= 4096 && strings.HasPrefix(p, "/") && path.Clean(p)==p && !strings.ContainsAny(p,"\x00\r\n\t\\")
}

// CaptureNVIDIACDI takes a trusted local spec and a new evidence directory.
// Unknown edits make the contract incomplete, even when some bytes are captured.
func CaptureNVIDIACDI(specFile, bundle, node, platform, root, image, driver, selected string, now time.Time) (CDICaptureReport,error) {
 r:= CDICaptureReport{Status:Unknown, Scope:"NVIDIA CDI file inventory only; no hooks, devices, or CUDA executed", Findings:[]string{}}
 if !gpuNodeName.MatchString(node) || (platform!="linux/amd64" && platform!="linux/arm64") || !validDigest(root) || !validDigest(image) || now.IsZero() { return r,fmt.Errorf("invalid node, platform or image digests") }
 if _,err:=gpuVersion(driver); err!=nil { return r,err }
 data,err:=boundedGPUFile(specFile,maxGPUContract); if err!=nil { return r,err }
 r.Digest=shaBytes(data)
 var s cdiSpec
 dec:=yaml.NewDecoder(bytes.NewReader(data)); dec.KnownFields(true)
 if err=dec.Decode(&s); err!=nil || dec.Decode(new(any))!=io.EOF { return r,fmt.Errorf("invalid or unsupported CDI document") }
 switch s.Version { case "0.3.0","0.4.0","0.5.0","0.6.0","0.7.0","0.8.0","1.0.0","1.1.0": default: return r,fmt.Errorf("unsupported CDI version") }
 r.SpecVersion=s.Version
 if s.Kind!="nvidia.com/gpu" || len(s.Devices)==0 || len(s.Devices)>256 { return r,fmt.Errorf("expected bounded nvidia.com/gpu device inventory") }
 deviceMap:=map[string]cdiEdits{}
 for _,d:=range s.Devices {
  key:=s.Kind+"="+d.Name
  if d.Name=="" || deviceMapHas(deviceMap,key) { return r,fmt.Errorf("empty or duplicate CDI device") }
  deviceMap[key]=d.ContainerEdits
 }
 edits:=[]cdiEdits{s.ContainerEdits}
 seenDevice:=map[string]bool{}
 for _,key:=range strings.Split(selected,",") {
  e,ok:=deviceMap[key]; if !ok || seenDevice[key] { return r,fmt.Errorf("unknown or duplicate selected CDI device") }
  seenDevice[key]=true; r.Devices=append(r.Devices,key); edits=append(edits,e)
 }
 if len(r.Devices)>32 { return r,fmt.Errorf("too many selected devices") }
 if err=os.Mkdir(bundle,0700); err!=nil { return r,fmt.Errorf("create new evidence directory: %w",err) }
 success:=false; defer func(){if !success { _=os.RemoveAll(bundle) }}()
 g:=gpuContract{SchemaVersion:1,RootDigest:root,ImageDigest:image,Platform:platform,NodeID:node,ObservedAt:now.UTC(),DriverVersion:driver,CDIDigest:r.Digest,CDIDevices:r.Devices,Mounts:[]gpuMount{}}
 seen:=map[string]bool{}
 captured:=map[string]string{}
 total:=int64(0); cuda:=false
 warn:=func(s string){ if len(r.Findings)<64 { r.Findings=append(r.Findings,s) } }
 for _,e:=range edits {
  r.DeclaredMounts+=len(e.Mounts); r.DeclaredHooks+=len(e.Hooks)
  if len(e.Env)>0 || len(e.Hooks)>0 || len(e.DeviceNodes)>0 || len(e.AdditionalGIDs)>0 || e.IntelRdt.Kind!=0 {warn("unmodeled environment, hook, device or other runtime edit; effective mount model incomplete")}
  for _,m:=range e.Mounts {
   if !cdiPath(m.HostPath) || !cdiPath(m.ContainerPath) || !gpuLibraryName.MatchString(path.Base(m.HostPath)) || !gpuLibraryName.MatchString(path.Base(m.ContainerPath)) || seen[m.ContainerPath] {warn("noncanonical, non-driver or duplicate mount omitted"); continue}
   seen[m.ContainerPath]=true
   ro,bind,unsupported:=false,false,false
   for _,o:=range m.Options { switch o {case "ro":ro=true;case "bind","rbind":bind=true;case "nosuid","nodev","private","rprivate":default:unsupported=true} }
   if !ro || !bind || unsupported || (m.Type!="" && m.Type!="bind") || len(g.Mounts)>=32 {warn("unsupported or writable CDI mount omitted"); continue}
   // No symlink chasing; generated CDI hook-created aliases remain unknown.
   b,err:=boundedGPUFile(m.HostPath,min(int64(maxGPULibrary),int64(maxGPUBytes)-total))
   if err!=nil {warn("driver evidence unavailable or oversized"); continue}
   if len(b)<4 || !bytes.Equal(b[:4],[]byte{0x7f,'E','L','F'}) {warn("non-ELF driver evidence omitted"); continue}
   file:=fmt.Sprintf("library-%02d.so",len(g.Mounts))
   if err=os.WriteFile(filepath.Join(bundle,file),b,0600); err!=nil{return r,err}
   total+=int64(len(b)); cuda=cuda || path.Base(m.ContainerPath)=="libcuda.so.1"
   digest:=shaBytes(b)
   g.Mounts=append(g.Mounts,gpuMount{Destination:m.ContainerPath,File:file,SHA256:digest,ReadOnly:true})
   captured[m.ContainerPath]=digest
  }
 }
 r.DeclaredCUDAAliases=declaredCDICUDAAliases(edits,captured)
 if !cuda {
  if len(r.DeclaredCUDAAliases)>0 {
   warn("libcuda.so.1 is declared by a hook referencing captured provider bytes; hook execution and effective loader state are unverified")
  } else {
   warn("no explicit libcuda.so.1 read-only mount or supported declared alias")
  }
 }
 r.CapturedBytes=total
 g.Complete=len(r.Findings)==0 && cuda; r.Complete=g.Complete; r.Mounts=len(g.Mounts)
 if r.Complete {r.Status=Pass}
 out,err:=json.MarshalIndent(g,"","  "); if err!=nil{return r,err}
 if err=os.WriteFile(filepath.Join(bundle,"contract.json"),append(out,'\n'),0600); err!=nil{return r,err}
 success=true
 return r,nil
}
func deviceMapHas(m map[string]cdiEdits,k string) bool { _,ok:=m[k];return ok }

// Only report a narrow same-directory versioned CUDA alias declared by an
// NVIDIA createContainer/create-symlinks hook. Never execute or project it.
// Conflicting declarations, unmodeled commands and targets without captured
// read-only bytes do not become evidence of an effective alias.
func declaredCDICUDAAliases(edits []cdiEdits,captured map[string]string) []CDICUDAAlias {
 type hook struct {
  HookName string `yaml:"hookName"`
  Path string `yaml:"path"`
  Args []string `yaml:"args"`
 }
 sources:=map[string]map[string]bool{}
 for _,e:=range edits {
  for _,node:=range e.Hooks {
   var h hook
   if node.Decode(&h)!=nil || h.HookName!="createContainer" || !cdiPath(h.Path) || path.Base(h.Path)!="nvidia-cdi-hook" || len(h.Args)<4 || len(h.Args)>2048 || path.Base(h.Args[0])!="nvidia-cdi-hook" || h.Args[1]!="create-symlinks" || len(h.Args)%2!=0 {continue}
   supported:=true
   for i:=2;i<len(h.Args);i+=2 {if h.Args[i]!="--link" {supported=false;break}}
   if !supported {continue}
   for i:=2;i<len(h.Args);i+=2 {
    src,dest,ok:=strings.Cut(h.Args[i+1],"::")
    if !ok || !cdiPath(dest) || path.Base(dest)!="libcuda.so.1" {continue}
    if sources[dest]==nil {sources[dest]=map[string]bool{}}
    // Include invalid alternatives in conflict detection: no path traversal,
    // no inferred links, and no claiming an uncaptured versioned source.
    if path.Base(src)!=src || !strings.HasPrefix(src,"libcuda.so.") || !gpuLibraryName.MatchString(src) || src=="libcuda.so.1" {
     sources[dest][""]=true;continue
    }
    sources[dest][path.Join(path.Dir(dest),src)]=true
   }
  }
 }
 var out []CDICUDAAlias
 for dest,targets:=range sources {
  if len(targets)!=1 {continue}
  for src:=range targets {
   if sha,ok:=captured[src];ok && src!="" {out=append(out,CDICUDAAlias{Destination:dest,DeclaredSource:src,SourceSHA256:sha})}
  }
 }
 sort.Slice(out,func(i,j int)bool{return out[i].Destination<out[j].Destination})
 return out
}
