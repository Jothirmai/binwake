package binwake

import (
	"archive/tar"
	"errors"
	"fmt"
	"path"
	"strings"
)

type node struct {
	size          int64
	payloadLayer  int
	secureExec    bool
	uid, gid      int
	acl           bool
	abi           *abiInfo
	archive       *archiveInfo
	kind          byte
	mode          int64
	link          string
	layer         string
	sha           string
	exe           executable
	dyn           *dynamicInfo
	cache         *loaderCache
	muslPath      string
	muslPathKnown bool
	shell         *shellPlan
	shellArg      *shellPlan
}
type layerEntry struct {
	name             string
	n                *node
	whiteout, opaque bool
	removalLayer     string
}
type filesystem struct {
	nodes            map[string]*node
	max              int
	workLeft         int64
	dependencies     bool
	options          Options
	recordAccess     bool
	accessPaths      map[string]map[string]bool
	accessCount      int
	accessExceeded   bool
	removed          map[string]string
	removalsExceeded bool
	shellDelegation  bool
	shellVars        map[string]string
	shellArgs        []string
	shellArgsKnown   bool
	shellEnvUnsafe   bool
}

func newFS(max int) *filesystem {
	return &filesystem{nodes: map[string]*node{"/": {kind: tar.TypeDir, mode: 0755}}, max: max, workLeft: 25_000_000}
}
func archivePath(s string) (string, error) {
	if s == "" || strings.ContainsRune(s, 0) || strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("invalid layer path %q", s)
	}
	for _, c := range strings.Split(s, "/") {
		if c == ".." {
			return "", fmt.Errorf("parent traversal in layer path %q", s)
		}
	}
	p := path.Clean("/" + s)
	if len(p) > 4096 {
		return "", errors.New("layer path exceeds limit")
	}
	return p, nil
}

var errMissing = errors.New("path not found")
var errLoop = errors.New("symlink loop")
var errNotDir = errors.New("intermediate component is not a directory")

func (f *filesystem) resolve(p string, makeDirs bool) (string, *node, error) {
	if !strings.HasPrefix(p, "/") || len(p) > 4096 || strings.ContainsRune(p, 0) {
		return "", nil, fmt.Errorf("invalid absolute path %q", p)
	}
	parts := strings.Split(p, "/")
	done := []string{}
	links := 0
	var traversed []string
	if f.recordAccess {
		traversed = append(traversed, "/")
	}
	for len(parts) > 0 {
		c := parts[0]
		parts = parts[1:]
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			if len(done) > 0 {
				done = done[:len(done)-1]
			}
			continue
		}
		x := "/" + strings.Join(append(append([]string(nil), done...), c), "/")
		n := f.nodes[x]
		if n != nil && n.kind == tar.TypeSymlink {
			links++
			if links > 40 {
				return x, nil, errLoop
			}
			if n.link == "" {
				return x, nil, errMissing
			}
			if strings.HasPrefix(n.link, "/") {
				done = nil
			}
			parts = append(strings.Split(n.link, "/"), parts...)
			continue
		}
		if n == nil {
			if !makeDirs {
				return x, nil, errMissing
			}
			if len(f.nodes) >= f.max {
				return x, nil, errors.New("filesystem entry limit reached")
			}
			n = &node{kind: tar.TypeDir, mode: 0755}
			f.nodes[x] = n
		}
		if f.recordAccess && n.kind == tar.TypeDir {
			traversed = append(traversed, x)
		}
		done = append(done, c)
		if len(parts) > 0 && n.kind != tar.TypeDir {
			return x, nil, errNotDir
		}
	}
	x := "/" + strings.Join(done, "/")
	if f.recordAccess && len(traversed) > 0 {
		if f.accessPaths == nil {
			f.accessPaths = map[string]map[string]bool{}
		}
		if f.accessPaths[x] == nil && len(f.accessPaths) < 8192 {
			f.accessPaths[x] = map[string]bool{}
		}
		if f.accessPaths[x] == nil {
			f.accessExceeded = true
		} else {
			for _, dir := range traversed {
				if !f.accessPaths[x][dir] {
					if f.accessCount >= 50000 {
						f.accessExceeded = true
						break
					}
					f.accessPaths[x][dir] = true
					f.accessCount++
				}
			}
		}
	}
	return x, f.nodes[x], nil
}

// Bound directory replacement and whiteout work even for adversarial tarballs.
func (f *filesystem) spend(n int) error {
	f.workLeft -= int64(n)
	if f.workLeft < 0 {
		return errors.New("filesystem metadata work budget exceeded")
	}
	return nil
}
func (f *filesystem) remove(p string, childrenOnly bool, layer string) error {
	n := f.nodes[p]
	if n == nil {
		return nil
	}
	if n.kind != tar.TypeDir {
		if !childrenOnly {
			f.recordRemoval(p, layer)
			delete(f.nodes, p)
		}
		return nil
	}
	if err := f.spend(len(f.nodes)); err != nil {
		return err
	}
	prefix := strings.TrimSuffix(p, "/") + "/"
	for k := range f.nodes {
		if k == "/" {
			continue
		}
		if (!childrenOnly && k == p) || strings.HasPrefix(k, prefix) {
			f.recordRemoval(k, layer)
			delete(f.nodes, k)
		}
	}
	return nil
}
func (f *filesystem) layer(entries []layerEntry) error {
	// Whiteouts affect only the previous layers, regardless of their position
	// in the tar. Apply them before inserting any current-layer entries.
	for _, e := range entries {
		if !e.whiteout && !e.opaque {
			continue
		}
		target := e.name
		parent, n, err := f.resolve(path.Dir(target), false)
		if errors.Is(err, errMissing) {
			continue
		}
		if err != nil {
			return fmt.Errorf("whiteout parent: %w", err)
		}
		if n == nil || n.kind != tar.TypeDir {
			return errNotDir
		}
		target = path.Join(parent, path.Base(target))
		if e.opaque { // e.name is the directory containing the opaque marker
			x, _, err := f.resolve(e.name, false)
			if errors.Is(err, errMissing) {
				continue
			}
			if err != nil {
				return err
			}
			if err := f.remove(x, true, e.removalLayer); err != nil {
				return err
			}
		} else {
			if err := f.remove(target, false, e.removalLayer); err != nil {
				return err
			}
		}
	}
	type pending struct {
		name, target string
		n            *node
	}
	var delayed []pending
	for _, e := range entries {
		if e.whiteout || e.opaque {
			continue
		}
		if e.name == "/" {
			f.nodes["/"] = e.n
			continue
		}
		parent, n, err := f.resolve(path.Dir(e.name), true)
		if err != nil {
			return fmt.Errorf("layer parent %s: %w", e.name, err)
		}
		if n == nil || n.kind != tar.TypeDir {
			return fmt.Errorf("layer parent %s: %w", e.name, errNotDir)
		}
		p := path.Join(parent, path.Base(e.name))
		delete(f.removed, p)
		if len(f.nodes) >= f.max && f.nodes[p] == nil {
			return errors.New("filesystem entry limit reached")
		}
		if old := f.nodes[p]; old != nil && old.kind == tar.TypeDir && e.n.kind != tar.TypeDir {
			if err := f.remove(p, false, e.n.layer); err != nil {
				return err
			}
		}
		if e.n.kind == tar.TypeLink {
			t, err := archivePath(e.n.link)
			if err != nil {
				return err
			}
			par, pn, err := f.resolve(path.Dir(t), false)
			if err == nil && pn.kind == tar.TypeDir {
				if target := f.nodes[path.Join(par, path.Base(t))]; target != nil && target.kind != tar.TypeLink && target.kind != tar.TypeDir {
					f.nodes[p] = target
					continue
				}
			} else if err != nil && !errors.Is(err, errMissing) {
				return err
			}
			f.nodes[p] = e.n
			delayed = append(delayed, pending{p, t, e.n})
			continue
		}
		f.nodes[p] = e.n
	}
	for len(delayed) > 0 {
		if err := f.spend(len(delayed)); err != nil {
			return err
		}
		next := []pending{}
		progress := false
		for _, d := range delayed {
			if f.nodes[d.name] != d.n {
				progress = true
				continue
			}
			p, par, err := f.resolve(path.Dir(d.target), false)
			if err == nil && par.kind == tar.TypeDir {
				if n := f.nodes[path.Join(p, path.Base(d.target))]; n != nil && n.kind != tar.TypeLink && n.kind != tar.TypeDir {
					f.nodes[d.name] = n
					progress = true
					continue
				}
			}
			next = append(next, d)
		}
		if !progress {
			return errors.New("unresolved or cyclic layer hardlinks")
		}
		delayed = next
	}
	return nil
}

// Track exact deleted paths for diagnostics, bounded independently of scan
// success. No deletion is inferred solely from an absent candidate-chain step.
func (f *filesystem) recordRemoval(p, layer string) {
	if layer == "" || f.removalsExceeded {
		return
	}
	if f.removed == nil {
		f.removed = map[string]string{}
	}
	if len(f.removed) < 8192 || f.removed[p] != "" {
		f.removed[p] = layer
	} else {
		f.removed = nil
		f.removalsExceeded = true
	}
}
func (f *filesystem) withRemoval(fail *failure, requested, resolved string) *failure {
	if fail != nil {
		fail.finding.Target = requested
		if layer := f.removed[resolved]; layer != "" && f.nodes[resolved] == nil {
			fail.finding.EvidenceLayer = layer
		}
	}
	return fail
}
