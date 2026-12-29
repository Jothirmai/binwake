package binwake

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const EvidenceMediaType = "application/vnd.binwake.startup-contract.v1+json"
const evidenceLimit = 32 << 20

func evidenceRef(ref string) (name.Digest, error) {
	if !strings.Contains(ref, "@") {
		return name.Digest{}, fmt.Errorf("digest-pinned evidence subject required")
	}
	d, e := name.NewDigest(ref)
	if e != nil || !validDigest(d.DigestStr()) {
		return name.Digest{}, fmt.Errorf("invalid digest-pinned evidence subject")
	}
	return d, nil
}
func validEvidenceRepo(repo string) bool {
	n, e := name.NewRepository(repo)
	return e == nil && n.Name() == repo
}
func (p AdmissionPolicy) allowedRepo(ref string) bool {
	d, e := evidenceRef(ref)
	return e == nil && containsString(p.RegistryRepositories, d.Context().Name())
}

// Publish the signed envelope as an OCI referrer by immutable artifact digest.
// The registry may maintain the OCI referrers fallback tag itself or through
// the library. Never push or mutate the subject image.
func PublishEvidence(ctx context.Context, ref string, env Envelope) (string, error) {
	d, e := evidenceRef(ref)
	if e != nil {
		return "", e
	}
	var s Statement
	if len(env.Payload) > evidenceLimit || len(env.Signature) != 64 || json.Unmarshal(env.Payload, &s) != nil || s.Predicate.Report.RootDigest != d.DigestStr() {
		return "", fmt.Errorf("envelope does not bind subject")
	}
	opts := []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain)}
	subject, e := remote.Get(d, opts...)
	if e != nil {
		return "", e
	}
	if e = verifyManifest(subject.Manifest, subject.Digest, subject.Size); e != nil || subject.Digest.String() != d.DigestStr() {
		return "", fmt.Errorf("subject digest mismatch")
	}
	b, e := json.Marshal(env)
	if e != nil || len(b) > evidenceLimit {
		return "", fmt.Errorf("oversized evidence")
	}
	img, e := mutate.AppendLayers(empty.Image, static.NewLayer(b, types.MediaType(EvidenceMediaType)))
	if e != nil {
		return "", e
	}
	img = mutate.MediaType(img, types.OCIManifestSchema1)
	img = mutate.ConfigMediaType(img, types.MediaType(EvidenceMediaType))
	img = mutate.Subject(img, subject.Descriptor).(v1.Image)
	hash, e := img.Digest()
	if e != nil {
		return "", e
	}
	artifact := d.Context().Digest(hash.String())
	if e = remote.Write(artifact, img, opts...); e != nil {
		return "", e
	}
	return artifact.Name(), nil
}

// Discover candidates only from the pinned repository; all candidates remain
// untrusted until signature, digest, contract and policy verification.
func DiscoverEvidence(ctx context.Context, ref string) ([]Envelope, error) {
	d, e := evidenceRef(ref)
	if e != nil {
		return nil, e
	}
	opts := []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain), remote.WithFilter("artifactType", EvidenceMediaType)}
	idx, e := remote.Referrers(d, opts...)
	if e != nil {
		return nil, e
	}
	im, e := idx.IndexManifest()
	if e != nil {
		return nil, e
	}
	if len(im.Manifests) > 64 {
		return nil, fmt.Errorf("referrer count exceeds budget")
	}
	var result []Envelope
	total := int64(0)
	for _, desc := range im.Manifests {
		if desc.ArtifactType != EvidenceMediaType || desc.MediaType != types.OCIManifestSchema1 || len(desc.URLs) > 0 {
			continue
		}
		if desc.Size < 0 || desc.Size > maxManifestSize {
			return nil, fmt.Errorf("invalid referrer manifest")
		}
		raw, e := remote.Get(d.Context().Digest(desc.Digest.String()), opts...)
		if e != nil {
			return nil, e
		}
		if e = verifyManifest(raw.Manifest, desc.Digest, desc.Size); e != nil {
			return nil, e
		}
		var m v1.Manifest
		if json.Unmarshal(raw.Manifest, &m) != nil || m.Subject == nil || m.Subject.Digest.String() != d.DigestStr() || m.Config.MediaType != types.MediaType(EvidenceMediaType) || len(m.Layers) != 1 {
			return nil, fmt.Errorf("invalid evidence manifest")
		}
		blob := m.Layers[0]
		if blob.MediaType != types.MediaType(EvidenceMediaType) || blob.Size < 0 || blob.Size > evidenceLimit || len(blob.URLs) > 0 || total+blob.Size > 64<<20 {
			return nil, fmt.Errorf("evidence download exceeds budget")
		}
		img, e := raw.Image()
		if e != nil {
			return nil, e
		}
		l, e := img.LayerByDigest(blob.Digest)
		if e != nil {
			return nil, e
		}
		r, e := l.Compressed()
		if e != nil {
			return nil, e
		}
		b, e := io.ReadAll(io.LimitReader(r, blob.Size+1))
		r.Close()
		if e != nil || int64(len(b)) != blob.Size || checkDigest(blob.Digest, b) != nil {
			return nil, fmt.Errorf("evidence blob integrity failure")
		}
		total += blob.Size
		var env Envelope
		if json.Unmarshal(b, &env) != nil {
			return nil, fmt.Errorf("invalid envelope JSON")
		}
		result = append(result, env)
	}
	return result, nil
}
