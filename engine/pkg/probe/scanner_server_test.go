package probe

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestScannerServerAuthValidationAndSSRFGuard(t *testing.T) {
	// Must refuse to start without >=16-byte token
	if _, err := NewScannerServer(ScannerServerConfig{AuthToken: "short"}); err == nil {
		t.Fatal("expected NewScannerServer to reject short AuthToken")
	}

	const validToken = "0123456789abcdef-updatetls-internal-token"
	srv, err := NewScannerServer(ScannerServerConfig{
		ListenAddr:    "127.0.0.1:0",
		AuthToken:     validToken,
		MaxConcurrent: 2,
		ScanTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewScannerServer failed: %v", err)
	}

	// 1. /healthz works without auth
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected /healthz response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Missing Bearer token -> 401
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", strings.NewReader(`{"host":"example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 3. Wrong Bearer token -> 401
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", strings.NewReader(`{"host":"example.com"}`))
	req.Header.Set("Authorization", "Bearer wrong-token-value-12345")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// 4. GET /internal/scan -> 405
	req = httptest.NewRequest(http.MethodGet, "/internal/scan", nil)
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", rec.Code)
	}

	// 5. Unknown JSON field -> 400
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", strings.NewReader(`{"host":"example.com","extra":1}`))
	req.Header.Set("Authorization", "Bearer "+validToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown JSON field, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 6. Oversized body (>2048B) -> 413
	huge := append([]byte(`{"host":"`), bytes.Repeat([]byte("a"), 3000)...)
	huge = append(huge, []byte(`"}`)...)
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", bytes.NewReader(huge))
	req.Header.Set("Authorization", "Bearer "+validToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized body, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 7. SSRF raw private IP -> 400
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", strings.NewReader(`{"host":"127.0.0.1"}`))
	req.Header.Set("Authorization", "Bearer "+validToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF private IP, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 8. Unknown protocol -> 400 fail-closed
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", strings.NewReader(`{"host":"example.com","protocol":"ssh"}`))
	req.Header.Set("Authorization", "Bearer "+validToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown protocol, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 9. Conflicting protocol + explicit port (doq on :443) -> 400 fail-closed
	req = httptest.NewRequest(http.MethodPost, "/internal/scan", strings.NewReader(`{"host":"example.com:443","protocol":"doq"}`))
	req.Header.Set("Authorization", "Bearer "+validToken)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting protocol/port, got %d (%s)", rec.Code, rec.Body.String())
	}
}
