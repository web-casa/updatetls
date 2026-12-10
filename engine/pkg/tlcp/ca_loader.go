package tlcp

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"os"
)

const maxCABundleBytes = 2 * 1024 * 1024 // 2 MiB

// LoadCABundle opens a local PEM CA bundle once, validates the open file descriptor via fstat
// (eliminating stat-then-open TOCTOU), enforces a 2 MiB size limit, strictly verifies ALL PEM
// blocks (rejecting trailing corrupted/truncated PEM data — Codex P1-3), and NEVER includes
// the filesystem path in returned errors.
func LoadCABundle(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("ca_bundle_empty_path: CA bundle path must not be empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("ca_bundle_unreadable: unable to open supplied CA bundle")
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
		return nil, errors.New("ca_bundle_invalid_type: supplied CA bundle must be a non-empty regular file")
	}
	if st.Size() > maxCABundleBytes {
		return nil, errors.New("ca_bundle_too_large: supplied CA bundle exceeds 2 MiB limit")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxCABundleBytes+1))
	if err != nil {
		return nil, errors.New("ca_bundle_read_failed: unable to read supplied CA bundle")
	}
	if len(raw) == 0 {
		return nil, errors.New("ca_bundle_invalid_type: supplied CA bundle is empty")
	}
	if len(raw) > maxCABundleBytes {
		return nil, errors.New("ca_bundle_too_large: supplied CA bundle exceeds 2 MiB limit")
	}

	certCount := 0
	rest := raw
	for {
		rest = bytes.TrimSpace(rest)
		if len(rest) == 0 {
			break
		}
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil, errors.New("ca_bundle_corrupt_pem: supplied CA bundle contains malformed or truncated PEM data")
		}
		if blk.Type != "CERTIFICATE" && blk.Type != "TRUSTED CERTIFICATE" {
			return nil, errors.New("ca_bundle_unexpected_block: supplied CA bundle contains non-certificate PEM block")
		}
		if len(blk.Bytes) == 0 {
			return nil, errors.New("ca_bundle_corrupt_pem: supplied CA bundle contains empty certificate block")
		}
		certCount++
	}
	if certCount == 0 {
		return nil, errors.New("ca_bundle_invalid_pem: supplied CA bundle contains no PEM CERTIFICATE blocks")
	}
	return raw, nil
}
