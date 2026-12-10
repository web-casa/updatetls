package probe

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ScannerServerConfig configures the isolated public TLS/HTTP3 scan worker HTTP server.
type ScannerServerConfig struct {
	ListenAddr    string
	AuthToken     string // Mandatory >=16-byte shared Bearer token (read from SCANNER_INTERNAL_TOKEN env, never CLI args)
	MaxConcurrent int    // Bounded concurrent public scans (default 8, clamped 1..32)
	ScanTimeout   time.Duration
}

type scannerReq struct {
	Host     string `json:"host"`
	Protocol string `json:"protocol,omitempty"`
}

// NewScannerServer constructs a hardened, auth-gated HTTP server exposing only:
//   - GET  /healthz        (unauthenticated liveness check)
//   - POST /internal/scan  (Bearer-authenticated, concurrency-capped public TLS/QUIC scan)
func NewScannerServer(cfg ScannerServerConfig) (*http.Server, error) {
	if len(strings.TrimSpace(cfg.AuthToken)) < 16 {
		return nil, errors.New("serve-scanner requires SCANNER_INTERNAL_TOKEN of at least 16 characters")
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 8
	}
	if maxConc > 32 {
		maxConc = 32
	}
	timeout := cfg.ScanTimeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	if timeout < 2*time.Second {
		timeout = 2 * time.Second
	}
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8081"
	}

	sem := make(chan struct{}, maxConc)
	expectedToken := []byte(strings.TrimSpace(cfg.AuthToken))

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeScannerJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeScannerJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"engine":  "updatetls-scanner",
			"version": EngineVersion,
		})
	})

	mux.HandleFunc("/internal/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeScannerJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}

		// Constant-time Bearer token check before reading body
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "Bearer ") {
			writeScannerJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer authorization"})
			return
		}
		gotToken := []byte(strings.TrimPrefix(authHdr, "Bearer "))
		if subtle.ConstantTimeCompare(gotToken, expectedToken) != 1 {
			writeScannerJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid bearer token"})
			return
		}

		ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
		if ct != "application/json" {
			writeScannerJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var payload scannerReq
		if err := dec.Decode(&payload); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeScannerJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds 2048 bytes"})
				return
			}
			writeScannerJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed JSON request body"})
			return
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			writeScannerJSON(w, http.StatusBadRequest, map[string]string{"error": "trailing data after JSON object"})
			return
		}

		host := strings.TrimSpace(payload.Host)
		if host == "" || len(host) > 260 {
			writeScannerJSON(w, http.StatusBadRequest, map[string]string{"error": "field host must be a non-empty domain string"})
			return
		}
		proto := strings.TrimSpace(payload.Protocol)
		if len(proto) > 32 {
			writeScannerJSON(w, http.StatusBadRequest, map[string]string{"error": "field protocol exceeds max length"})
			return
		}

		// Fail-fast concurrency gate
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			w.Header().Set("Retry-After", "5")
			writeScannerJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scanner worker is at capacity"})
			return
		}

		scanCtx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		res, err := ScanPublicHostWithOptions(scanCtx, ScanOptions{
			Host:     host,
			Protocol: proto,
		})
		if err != nil {
			writeScannerJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeScannerJSON(w, http.StatusOK, res)
	})

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      timeout + 5*time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}
	return srv, nil
}

func writeScannerJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

// RunScannerServer starts the isolated HTTP scan worker and shuts down cleanly on ctx cancellation.
func RunScannerServer(ctx context.Context, cfg ScannerServerConfig) error {
	srv, err := NewScannerServer(cfg)
	if err != nil {
		return err
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
		return nil
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("scanner server failed: %w", err)
		}
		return nil
	}
}
