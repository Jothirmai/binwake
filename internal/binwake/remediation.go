package binwake

// Remediation describes bounded, actionable investigation; avoid guessing
// Dockerfile lines, package versions or host configuration.
func remediation(code string) string {
	switch code {
	case "ARCH_MISMATCH", "CONFIG_PLATFORM_MISMATCH", "SCOPE_ARCH_MISMATCH":
		return "Rebuild the affected artifact for the manifest target architecture; verify cross-stage COPY uses the target build output."
	case "LIBRARY_MISSING", "ELF_LOADER_UNRESOLVED":
		return "Include the required target-platform loader/library and verify its final image path and search configuration."
	case "LIBRARY_VERSION_MISMATCH", "ABI_SYMBOL_MISSING", "ABI_BINDING_UNVERIFIED", "ABI_BINDING_AMBIGUOUS":
		return "Rebuild against the target runtime library ABI or install a compatible library; validate with a trusted native smoke test."
	case "CPU_ISA_MISMATCH", "CPU_TARGET_UNSPECIFIED":
		return "Declare the actual target CPU profile and rebuild with a compatible compiler ISA baseline."
	case "PERMISSION_MODE_DENIED", "PERMISSION_ACCESS_UNVERIFIED":
		return "Check launch UID/GID and file/directory access in the final image and deployment security context."
	case "DEPLOYMENT_MOUNT_SHADOWS_STARTUP", "DEPLOYMENT_MOUNT_UNVERIFIED", "DEPLOYMENT_CONTEXT_UNSUPPORTED":
		return "Validate the exact admitted workload and external mount/environment inputs; do not treat image-only evidence as deployment evidence."
	case "STARTUP_MISSING", "COMMAND_NOT_FOUND", "NOT_EXECUTABLE":
		return "Verify the final image startup path, PATH, executable mode and layer removal evidence."
	case "IMAGE_ASSERTION_MISMATCH":
		return "Check the numbered policy assertion against the final image configuration and filesystem; rebuild or update the intended contract."
	case "IMAGE_ASSERTION_UNVERIFIED", "OCI_ARCHIVE_INCOMPLETE":
		return "Inspect archive integrity, supported path metadata, and resource limits; keep the gate closed until verified."
	case "LAYER_PAYLOAD_BUDGET_EXCEEDED":
		return "Remove unneeded intermediate file payloads during the same build layer or use a multi-stage build."
	case "INSPECTION_INCOMPLETE", "SCOPE_LIMIT", "ABI_METADATA_INCOMPLETE":
		return "Review the inspection limits and unsupported metadata; increase bounds only for trusted workloads or retain an independent runtime gate."
	}
	return ""
}
