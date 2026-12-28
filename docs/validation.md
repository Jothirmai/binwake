# Validation evidence

The following public container failures were independently verified at the binary level before product construction. Original and corrected images are immutable references. The comparison does not require running any image.

| Image child manifest | Expected native result | Evidence |
|---|---|---|
| docker.io/calico/istio-ztunnel@sha256:5e5f9bef82e16e38833ddd37f92d14bcb232c7538e237cb87362380331294ea5 | FAIL (ARM64 image, AMD64 /usr/bin/ztunnel) | [Calico issue #13183](https://github.com/projectcalico/calico/issues/13183) |
| docker.io/calico/istio-ztunnel@sha256:067c56226281b6324e2ab8a1716bce3b1d04ee9949704244e6a2a55a53b3f862 | PASS (ARM64 executable and loader) | corrected v3.33.0 control |
| docker.io/bitnami/minideb@sha256:e9e96c13cfec9f22f932d616c3fe0c2f843227ba118b205cd1e8959c97e9848c | FAIL (AMD64 image, ARM64 /usr/bin/bash) | [Bitnami issue #241](https://github.com/bitnami/minideb/issues/241) |
| docker.io/bitnami/minideb@sha256:b7079b39e68eec9d784ac6eddcc1dbde7fd7f2084db7bb46a109ae3e5a623036 | PASS (AMD64 executable and loader) | corrected control, uncompressed OCI layer |

In the head-to-head experiment, Crane v0.22.1 passed both broken images because image format validation is a different check; Container Structure Test v1.22.1 file-existence assertions passed both; Tare v0.2.0 detected Calico with an explicit scan path (missing loader/dependencies), but passed the broken Bitnami image. This is not a claim these tools cannot detect these failures with different configuration or runtime tests.

Binwake's native static startup-chain test correctly classified all four verified OCI layout snapshots. These tests establish a specific detection capability, not a production crash reproduction on native ARM64 hardware or a general claim of superior scanner quality.

To run the exact pinned images via registry reads:

```sh
bash scripts/verify-real-images.sh ./binwake
```

The script makes ordinary, read-only pulls for those four public immutable references. It is opt-in and not executed by CI by default.
