package binwake

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// TargetProfile is an operator-supplied observation, not a cryptographic
// attestation that the eventual Kubernetes scheduler will use this host.
type TargetProfile struct {
	SchemaVersion int       `json:"schema_version"`
	Platform      string    `json:"platform"`
	KernelRelease string    `json:"kernel_release"`
	ObservedAt    time.Time `json:"observed_at"`
	Source        string    `json:"source"`
}

var kernelReleasePattern = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)(?:[-+._][[:alnum:]._+~-]*)?$`)

func normalizeKernelRelease(release string) (string, error) {
	if len(release) > 128 {
		return "", fmt.Errorf("kernel release too long")
	}
	m := kernelReleasePattern.FindStringSubmatch(release)
	if m == nil {
		return "", fmt.Errorf("unsupported kernel release")
	}
	nums := make([]uint64, 3)
	for i := range nums {
		v, e := strconv.ParseUint(m[i+1], 10, 32)
		if e != nil {
			return "", fmt.Errorf("invalid kernel version")
		}
		nums[i] = v
	}
	if nums[0] == 0 || nums[0] > 255 || nums[1] > 255 {
		return "", fmt.Errorf("kernel version outside modeled cache encoding")
	}
	// Linux KERNEL_VERSION clamps the third component at 255.
	return fmt.Sprintf("%d.%d.%d", nums[0], nums[1], min(nums[2], 255)), nil
}
func (p TargetProfile) Validate() (string, error) {
	if p.SchemaVersion != 1 || !supported(p.Platform) || p.Source != "local-linux-uname" || p.ObservedAt.IsZero() {
		return "", fmt.Errorf("invalid target profile schema, platform or provenance")
	}
	return normalizeKernelRelease(p.KernelRelease)
}
func (o *Options) BindTargetProfile(p TargetProfile) error {
	k, e := p.Validate()
	if e != nil {
		return e
	}
	if o.Platform != "all" && o.Platform != p.Platform || o.RequirePlatforms != "" && o.RequirePlatforms != p.Platform {
		return fmt.Errorf("target profile and selected platform disagree")
	}
	if o.TargetKernel != "" && o.TargetKernel != k {
		return fmt.Errorf("target profile and explicit target kernel disagree")
	}
	b, e := json.Marshal(p)
	if e != nil {
		return e
	}
	o.Platform = p.Platform
	o.RequirePlatforms = p.Platform
	o.TargetKernel = k
	o.TargetProfileHash = shaBytes(b)
	o.TargetProfilePlatform = p.Platform
	return nil
}
