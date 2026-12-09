//go:build cgo && tongsuo

package tlcp

/*
#cgo CFLAGS: -I/opt/tongsuo/include
#cgo LDFLAGS: -L/opt/tongsuo/lib64 -L/opt/tongsuo/lib -lssl -lcrypto
#include <stdlib.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

static int updatetls_tongsuo_ntls_probe(int fd, const char *sni, char *cipher_out, size_t cipher_cap, int *cert_count_out, char *err_out, size_t err_cap) {
	SSL_CTX *ctx = SSL_CTX_new(NTLS_client_method());
	if (!ctx) {
		snprintf(err_out, err_cap, "SSL_CTX_new(NTLS_client_method) failed");
		return -1;
	}
	SSL_CTX_enable_ntls(ctx);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

	SSL *ssl = SSL_new(ctx);
	if (!ssl) {
		SSL_CTX_free(ctx);
		snprintf(err_out, err_cap, "SSL_new failed");
		return -2;
	}
	if (sni && sni[0] != '\0') {
		SSL_set_tlsext_host_name(ssl, sni);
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

// ProbeTLCP performs a full GB/T 38636 TLCP 1.1 cryptographic handshake using Tongsuo's NTLS_client_method().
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

	d := &net.Dialer{Timeout: 4 * time.Second}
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

	cSNI := C.CString(serverName)
	defer C.free(unsafe.Pointer(cSNI))

	var cipherBuf [128]C.char
	var errBuf [256]C.char
	var certCount C.int

	rc := C.updatetls_tongsuo_ntls_probe(
		C.int(rawFile.Fd()),
		cSNI,
		&cipherBuf[0],
		C.size_t(len(cipherBuf)),
		&certCount,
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

	obs.Status = "tlcp_full_handshake_verified"
	obs.ProtocolVersion = "TLCP 1.1 (0x0101)"
	obs.CipherSuite = C.GoString(&cipherBuf[0])
	obs.DualCertCount = int(certCount)
	obs.Summary = fmt.Sprintf(
		"Verified full GB/T 38636 TLCP 1.1 cryptographic handshake via CGO/Tongsuo NTLS on %s (cipher=%s, dual-cert chain=%d) in %dms.",
		addr, obs.CipherSuite, obs.DualCertCount, obs.HandshakeMs,
	)
	return obs
}
