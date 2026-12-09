//go:build cgo && tongsuo

package tlcp

/*
#cgo CFLAGS: -I/opt/tongsuo/include
#cgo LDFLAGS: -L/opt/tongsuo/lib64 -L/opt/tongsuo/lib -lssl -lcrypto
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

static int updatetls_tongsuo_ntls_probe(
	int fd,
	const char *sni,
	int timeout_ms,
	char *cipher_out,
	size_t cipher_cap,
	int *cert_count_out,
	int *cert_verified_out,
	char *verify_err_out,
	size_t verify_err_cap,
	char *err_out,
	size_t err_cap
) {
	// Bound blocking C socket I/O so silent peers can never hang SSL_connect (Codex P1-2)
	if (timeout_ms < 200) timeout_ms = 200;
	struct timeval tv;
	tv.tv_sec = timeout_ms / 1000;
	tv.tv_usec = (timeout_ms % 1000) * 1000;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	SSL_CTX *ctx = SSL_CTX_new(NTLS_client_method());
	if (!ctx) {
		snprintf(err_out, err_cap, "SSL_CTX_new(NTLS_client_method) failed");
		return -1;
	}
	SSL_CTX_enable_ntls(ctx);
	SSL_CTX_set_default_verify_paths(ctx);
	// Complete handshake to inspect cipher & dual certs, then check SSL_get_verify_result honestly (Codex P1-1)
	SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

	SSL *ssl = SSL_new(ctx);
	if (!ssl) {
		SSL_CTX_free(ctx);
		snprintf(err_out, err_cap, "SSL_new failed");
		return -2;
	}
	if (sni && sni[0] != '\0') {
		SSL_set_tlsext_host_name(ssl, sni);
		SSL_set1_host(ssl, sni);
	}
	SSL_set_fd(ssl, fd);

	int rc = SSL_connect(ssl);
	if (rc != 1) {
		unsigned long e = ERR_get_error();
		ERR_error_string_n(e, err_out, err_cap);
		SSL_free(ssl);
		SSL_CTX_free(ctx);
		return -3;
	}

	const char *cname = SSL_get_cipher_name(ssl);
	if (cname) {
		snprintf(cipher_out, cipher_cap, "%s", cname);
	}
	STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
	*cert_count_out = chain ? sk_X509_num(chain) : 0;

	X509 *peer = SSL_get_peer_certificate(ssl);
	long vres = SSL_get_verify_result(ssl);
	if (peer != NULL && vres == X509_V_OK) {
		*cert_verified_out = 1;
	} else {
		*cert_verified_out = 0;
		const char *vmsg = peer == NULL ? "no peer certificate presented" : X509_verify_cert_error_string(vres);
		snprintf(verify_err_out, verify_err_cap, "%s", vmsg ? vmsg : "certificate verification failed");
	}
	if (peer != NULL) {
		X509_free(peer);
	}

	SSL_shutdown(ssl);
	SSL_free(ssl);
	SSL_CTX_free(ctx);
	return 0;
}
*/
import "C"

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"
	"unsafe"
)

// TongsuoCGOEnabled reports that this binary was compiled with full CGO/Tongsuo NTLS support.
func TongsuoCGOEnabled() bool {
	return true
}

// ProbeTLCP performs a bounded GB/T 38636 TLCP 1.1 cryptographic handshake using Tongsuo's NTLS_client_method(),
// verifying peer certificate chain and hostname honesty via SSL_get_verify_result().
func ProbeTLCP(ctx context.Context, dialHost, serverName string, port int) TLCPObservation {
	addr := net.JoinHostPort(dialHost, strconv.Itoa(port))
	if serverName == "" {
		serverName = dialHost
	}
	obs := TLCPObservation{
		Schema:      "updatetls.tlcp.v1",
		Target:      addr,
		Host:        serverName,
		Port:        port,
		AdapterMode: "cgo-tongsuo-ntls",
	}

	deadline := time.Now().Add(4 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	d := &net.Dialer{Deadline: deadline}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		obs.Status = "probe_failed"
		obs.HandshakeMs = time.Since(start).Milliseconds()
		obs.Error = err.Error()
		obs.Summary = fmt.Sprintf("TCP connection to %s failed: %v", addr, err)
		return obs
	}
	defer conn.Close()

	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		obs.Status = "probe_failed"
		obs.Error = "non-TCP connection"
		return obs
	}
	rawFile, err := tcpConn.File()
	if err != nil {
		obs.Status = "probe_failed"
		obs.Error = err.Error()
		return obs
	}
	defer rawFile.Close()

	remMs := int(time.Until(deadline).Milliseconds())
	if remMs <= 0 {
		obs.Status = "probe_failed"
		obs.Error = "context deadline exceeded before NTLS handshake"
		return obs
	}

	cSNI := C.CString(serverName)
	defer C.free(unsafe.Pointer(cSNI))

	var cipherBuf [128]C.char
	var verifyErrBuf [256]C.char
	var errBuf [256]C.char
	var certCount C.int
	var certVerified C.int

	rc := C.updatetls_tongsuo_ntls_probe(
		C.int(rawFile.Fd()),
		cSNI,
		C.int(remMs),
		&cipherBuf[0],
		C.size_t(len(cipherBuf)),
		&certCount,
		&certVerified,
		&verifyErrBuf[0],
		C.size_t(len(verifyErrBuf)),
		&errBuf[0],
		C.size_t(len(errBuf)),
	)
	obs.HandshakeMs = time.Since(start).Milliseconds()
	if rc != 0 {
		obs.Status = "not_tlcp"
		obs.Error = C.GoString(&errBuf[0])
		obs.Summary = fmt.Sprintf("Tongsuo NTLS handshake to %s did not succeed: %s", addr, obs.Error)
		return obs
	}

	obs.ProtocolVersion = "TLCP 1.1 (0x0101)"
	obs.CipherSuite = C.GoString(&cipherBuf[0])
	obs.DualCertCount = int(certCount)
	obs.CertVerified = certVerified == 1
	if obs.CertVerified {
		obs.Status = "tlcp_full_handshake_verified"
		obs.Summary = fmt.Sprintf(
			"Verified full GB/T 38636 TLCP 1.1 handshake & trusted certificate chain via CGO/Tongsuo NTLS on %s (cipher=%s, dual-cert chain=%d) in %dms.",
			addr, obs.CipherSuite, obs.DualCertCount, obs.HandshakeMs,
		)
	} else {
		obs.Status = "tlcp_handshake_unverified_cert"
		obs.CertVerifyError = C.GoString(&verifyErrBuf[0])
		obs.Summary = fmt.Sprintf(
			"Completed GB/T 38636 TLCP 1.1 handshake via CGO/Tongsuo NTLS on %s (cipher=%s, dual-cert chain=%d) in %dms, but peer certificate FAILED trust/hostname verification (%s).",
			addr, obs.CipherSuite, obs.DualCertCount, obs.HandshakeMs, obs.CertVerifyError,
		)
	}
	return obs
}
