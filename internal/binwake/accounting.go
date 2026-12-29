package binwake

// LayerAccounting counts regular-file logical payloads, excluding tar headers,
// directory metadata and compression. A surviving hardlink retains its payload.
type LayerAccounting struct {
	PayloadBytes          int64          `json:"payload_bytes"`
	VisiblePayloadBytes   int64          `json:"visible_payload_bytes"`
	DiscardedPayloadBytes int64          `json:"discarded_payload_bytes"`
	Layers                []LayerPayload `json:"layers"`
}
type LayerPayload struct {
	Digest              string `json:"digest"`
	CompressedBytes     int64  `json:"compressed_bytes"`
	UncompressedBytes   int64  `json:"uncompressed_bytes"`
	PayloadBytes        int64  `json:"payload_bytes"`
	VisiblePayloadBytes int64  `json:"visible_payload_bytes"`
}
