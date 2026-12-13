//go:build cgo && tongsuo

package tlcp

/*
// Header and library search paths are intentionally NOT hard-coded here (Codex P2-13).
// Supply CGO_CFLAGS and CGO_LDFLAGS via scripts/build-tongsuo.sh or Dockerfile.tongsuo.
#cgo LDFLAGS: -lssl -lcrypto
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#define UPDATETLS_MODE_TLCP    0
#define UPDATETLS_MODE_RFC8998 1
#define UPDATETLS_MODE_SM2PQC  2

typedef struct {
	int      present;
	char     subject[320];
	char     issuer[320];
	char     pubkey_alg[64];
	uint32_t ku_mask;
	int      ku_present;
	int      ku_valid;
	int      verified;
	char     verify_err[192];
	char     not_before[32];
	char     not_after[32];
} updatetls_cert_info;

typedef struct {
	int                 rc; // 0=ok, -1=config_err, -2=ca_err, -3=handshake_err, -4=canceled, -5=timeout
	char                tongsuo_ver[128];
	char                proto_ver[64];
	char                cipher[128];
	char                group[64];
	char                peer_sig[64];
	int                 cert_count;
	int                 cert_verified;
	char                verify_err[256];
	char                err_msg[256];
	updatetls_cert_info sign_cert;
	updatetls_cert_info enc_cert;
	updatetls_cert_info leaf_cert;
} updatetls_probe_result;

static int64_t monotonic_ms(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0;
	}
	return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static void drain_err_queue(char *out, size_t cap) {
	unsigned long e = ERR_get_error();
	if (e != 0 && out != NULL && cap > 0) {
		ERR_error_string_n(e, out, cap);
	}
	// Drain any remaining queued errors (bounded) so thread error stack stays clean
	for (int i = 0; i < 32 && ERR_get_error() != 0; i++) {
	}
}

static void format_x509_name(X509_NAME *name, char *out, size_t cap) {
	if (!name || !out || cap == 0) {
		return;
	}
	out[0] = '\0';
	BIO *bio = BIO_new(BIO_s_mem());
	if (!bio) {
		return;
	}
	if (X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253) >= 0) {
		char *data = NULL;
		long n = BIO_get_mem_data(bio, &data);
		if (n > 0 && data != NULL) {
			size_t cp = (size_t)n;
			if (cp >= cap) {
				cp = cap - 1;
			}
			memcpy(out, data, cp);
			out[cp] = '\0';
		}
	}
	BIO_free(bio);
}

static void format_asn1_time(const ASN1_TIME *t, char *out, size_t cap) {
	if (!t || !out || cap < 21) {
		return;
	}
	struct tm tm_val;
	memset(&tm_val, 0, sizeof(tm_val));
	if (ASN1_TIME_to_tm(t, &tm_val) == 1) {
		snprintf(
			out, cap, "%04d-%02d-%02dT%02d:%02d:%02dZ",
			tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
			tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec
		);
	}
}

static void extract_pubkey_alg(X509 *cert, char *out, size_t cap) {
	if (!cert || !out || cap == 0) {
		return;
	}
	out[0] = '\0';
	EVP_PKEY *pk = X509_get0_pubkey(cert); // borrowed
	if (!pk) {
		snprintf(out, cap, "unknown");
		return;
	}
	if (EVP_PKEY_is_a(pk, "SM2")) {
		snprintf(out, cap, "SM2");
		return;
	}
	if (EVP_PKEY_is_a(pk, "EC")) {
		char grp[64];
		size_t glen = 0;
		memset(grp, 0, sizeof(grp));
		if (EVP_PKEY_get_utf8_string_param(pk, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof(grp), &glen) == 1 && grp[0] != '\0') {
			if (strcmp(grp, "SM2") == 0 || strcmp(grp, "sm2") == 0) {
				snprintf(out, cap, "SM2");
			} else {
				snprintf(out, cap, "ECDSA-%s", grp);
			}
			return;
		}
	}
	const char *tname = EVP_PKEY_get0_type_name(pk); // borrowed
	if (tname && tname[0] != '\0') {
		snprintf(out, cap, "%s", tname);
	} else {
		snprintf(out, cap, "unknown");
	}
}

// verify_one_x509 performs an independent X509_STORE_CTX chain, validity, purpose, and
// DNS/IP identity verification on a single leaf certificate (eliminating NTLS shared verify_result overwrite — Codex P0-1).
static int verify_one_x509(
	X509_STORE *store,
	X509 *leaf,
	STACK_OF(X509) *untrusted_chain,
	const char *verify_name,
	int verify_is_ip,
	char *err_out,
	size_t err_cap
) {
	if (!store || !leaf) {
		snprintf(err_out, err_cap, "missing certificate or trust store");
		return 0;
	}
	X509_STORE_CTX *sctx = X509_STORE_CTX_new();
	if (!sctx) {
		snprintf(err_out, err_cap, "X509_STORE_CTX_new failed");
		return 0;
	}
	if (X509_STORE_CTX_init(sctx, store, leaf, untrusted_chain) != 1) {
		snprintf(err_out, err_cap, "X509_STORE_CTX_init failed");
		X509_STORE_CTX_free(sctx);
		return 0;
	}
	if (X509_STORE_CTX_set_purpose(sctx, X509_PURPOSE_SSL_SERVER) != 1) {
		snprintf(err_out, err_cap, "X509_STORE_CTX_set_purpose failed");
		X509_STORE_CTX_free(sctx);
		return 0;
	}
	X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(sctx);
	if (!param) {
		snprintf(err_out, err_cap, "missing X509_VERIFY_PARAM");
		X509_STORE_CTX_free(sctx);
		return 0;
	}
	if (verify_name && verify_name[0] != '\0') {
		int ok = verify_is_ip
			? X509_VERIFY_PARAM_set1_ip_asc(param, verify_name)
			: X509_VERIFY_PARAM_set1_host(param, verify_name, 0);
		if (ok != 1) {
			snprintf(err_out, err_cap, "invalid verification identity parameter");
			X509_STORE_CTX_free(sctx);
			return 0;
		}
	}

	ERR_clear_error();
	int vrc = X509_verify_cert(sctx);
	if (vrc != 1) {
		int verr = X509_STORE_CTX_get_error(sctx);
		const char *vmsg = X509_verify_cert_error_string(verr);
		snprintf(err_out, err_cap, "%s", vmsg ? vmsg : "certificate verification failed");
		X509_STORE_CTX_free(sctx);
		return 0;
	}
	X509_STORE_CTX_free(sctx);
	return 1;
}

static void populate_cert_info(
	X509 *cert,
	int role, // 0=sign, 1=enc, 2=leaf
	X509_STORE *store,
	STACK_OF(X509) *chain,
	const char *verify_name,
	int verify_is_ip,
	updatetls_cert_info *out
) {
	if (!cert || !out) {
		return;
	}
	out->present = 1;
	format_x509_name(X509_get_subject_name(cert), out->subject, sizeof(out->subject));
	format_x509_name(X509_get_issuer_name(cert), out->issuer, sizeof(out->issuer));
	extract_pubkey_alg(cert, out->pubkey_alg, sizeof(out->pubkey_alg));
	format_asn1_time(X509_get0_notBefore(cert), out->not_before, sizeof(out->not_before));
	format_asn1_time(X509_get0_notAfter(cert), out->not_after, sizeof(out->not_after));

	uint32_t ku = X509_get_key_usage(cert);
	if (ku == UINT32_MAX) {
		out->ku_present = 0;
		out->ku_mask = 0;
	} else {
		out->ku_present = 1;
		out->ku_mask = ku;
	}

	// GB/T 20518 / Tongsuo 8.5.0 NTLS KeyUsage validation (matches ntls_check_cert_key_usage)
	if (role == 0) { // sign cert
		out->ku_valid = out->ku_present && ((out->ku_mask & (KU_DIGITAL_SIGNATURE | KU_NON_REPUDIATION)) != 0);
	} else if (role == 1) { // enc cert
		out->ku_valid = out->ku_present && ((out->ku_mask & (KU_KEY_ENCIPHERMENT | KU_DATA_ENCIPHERMENT | KU_KEY_AGREEMENT)) != 0);
	} else { // TLS 1.3 leaf cert: if KU present, must permit digitalSignature
		out->ku_valid = !out->ku_present || ((out->ku_mask & KU_DIGITAL_SIGNATURE) != 0);
	}

	int ok = verify_one_x509(store, cert, chain, verify_name, verify_is_ip, out->verify_err, sizeof(out->verify_err));
	if (ok && !out->ku_valid) {
		ok = 0;
		if (role == 0) {
			snprintf(out->verify_err, sizeof(out->verify_err), "signing certificate missing required keyUsage (digitalSignature/nonRepudiation)");
		} else if (role == 1) {
			snprintf(out->verify_err, sizeof(out->verify_err), "encryption certificate missing required keyUsage (keyEncipherment/dataEncipherment/keyAgreement)");
		} else {
			snprintf(out->verify_err, sizeof(out->verify_err), "leaf certificate missing required keyUsage (digitalSignature)");
		}
	}
	out->verified = ok;
}

static int load_ca_pem_into_ctx(SSL_CTX *ctx, const char *ca_pem, int ca_pem_len, char *err_out, size_t err_cap) {
	X509_STORE *store = X509_STORE_new();
	if (!store) {
		snprintf(err_out, err_cap, "ca_store_alloc_failed");
		return 0;
	}
	BIO *bio = BIO_new_mem_buf(ca_pem, ca_pem_len);
	if (!bio) {
		X509_STORE_free(store);
		snprintf(err_out, err_cap, "ca_bio_alloc_failed");
		return 0;
	}

	int loaded = 0;
	for (;;) {
		ERR_clear_error();
		X509 *cert = PEM_read_bio_X509_AUX(bio, NULL, NULL, NULL);
		if (!cert) {
			unsigned long e = ERR_peek_last_error();
			// Only accept clean EOF with NO_START_LINE after loading >=1 cert (Codex P1-3)
			if (ERR_GET_LIB(e) == ERR_LIB_PEM && ERR_GET_REASON(e) == PEM_R_NO_START_LINE && BIO_eof(bio) && loaded > 0) {
				ERR_clear_error();
				break;
			}
			drain_err_queue(NULL, 0);
			BIO_free(bio);
			X509_STORE_free(store);
			snprintf(err_out, err_cap, "ca_bundle_corrupt_pem: failed parsing certificate block in CA bundle");
			return 0;
		}
		if (X509_STORE_add_cert(store, cert) == 1) {
			loaded++;
		} else {
			unsigned long e = ERR_peek_last_error();
			if (ERR_GET_LIB(e) == ERR_LIB_X509 && ERR_GET_REASON(e) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
				ERR_clear_error();
			} else {
				X509_free(cert);
				BIO_free(bio);
				X509_STORE_free(store);
				snprintf(err_out, err_cap, "ca_bundle_store_add_failed");
				return 0;
			}
		}
		X509_free(cert);
	}
	BIO_free(bio);
	if (loaded == 0) {
		X509_STORE_free(store);
		snprintf(err_out, err_cap, "ca_bundle_invalid_pem: zero certificates loaded");
		return 0;
	}
	// Completely replace the default trust store (never silently augment system roots)
	SSL_CTX_set_cert_store(ctx, store);
	return 1;
}

// load_default_system_ca_into_ctx loads Tongsuo's configured default paths PLUS the host OS
// CA bundle so custom-prefix Tongsuo builds (/opt/tongsuo/ssl) never run with an empty trust store (Codex P1-1).
static int load_default_system_ca_into_ctx(SSL_CTX *ctx) {
	int ok = SSL_CTX_set_default_verify_paths(ctx);
	const char *bundles[] = {
		"/etc/ssl/certs/ca-certificates.crt",                  // Debian / Ubuntu / Alpine
		"/etc/pki/tls/certs/ca-bundle.crt",                    // RHEL / Rocky / Alma / openEuler
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",   // Fedora / RHEL unified trust
		"/etc/ssl/ca-bundle.pem",                              // openSUSE
		"/etc/ssl/cert.pem",                                   // macOS / BSD / Alpine
		NULL
	};
	int loaded_sys = 0;
	for (int i = 0; bundles[i] != NULL; i++) {
		if (access(bundles[i], R_OK) == 0) {
			ERR_clear_error();
			if (SSL_CTX_load_verify_locations(ctx, bundles[i], NULL) == 1) {
				loaded_sys = 1;
				break;
			}
			drain_err_queue(NULL, 0);
		}
	}
	return (ok == 1 || loaded_sys == 1) ? 1 : 0;
}

static int check_cancel_or_deadline(int cancel_fd, int64_t deadline_ms) {
	if (cancel_fd >= 0) {
		struct pollfd pfd;
		pfd.fd = cancel_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
			return -4;
		}
	}
	if (monotonic_ms() >= deadline_ms) {
		return -5;
	}
	return 0;
}

static const char *updatetls_tongsuo_version_str(void) {
	const char *v = OpenSSL_version(TONGSUO_VERSION);
	if (v && v[0] != '\0') {
		return v;
	}
	return OpenSSL_version(OPENSSL_VERSION);
}

static void updatetls_tongsuo_probe(
	int fd,
	int cancel_fd,
	int mode,
	const char *sni,
	const char *verify_name,
	int verify_is_ip,
	const char *ca_pem,
	int ca_pem_len,
	int strict_verify,
	const char *ciphersuites_override,
	int timeout_ms,
	updatetls_probe_result *res
) {
	memset(res, 0, sizeof(*res));
	res->rc = -1;
	snprintf(res->tongsuo_ver, sizeof(res->tongsuo_ver), "%s", updatetls_tongsuo_version_str());

	SSL_CTX *ctx = NULL;
	SSL *ssl = NULL;
	X509 *owned_leaf = NULL;

	if (timeout_ms <= 0) {
		res->rc = -5;
		snprintf(res->err_msg, sizeof(res->err_msg), "deadline exceeded before handshake");
		return;
	}
	// Anchor absolute monotonic deadline BEFORE SSL_CTX/CA setup so preparation counts against budget (Codex P2-5)
	int64_t deadline_ms = monotonic_ms() + (int64_t)timeout_ms;

	// Put socket fd into nonblocking mode for absolute-deadline poll() loop (Codex P1-2)
	int flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		res->rc = -1;
		snprintf(res->err_msg, sizeof(res->err_msg), "failed enabling nonblocking socket mode");
		return;
	}

	ERR_clear_error();
	if (mode == UPDATETLS_MODE_TLCP) {
		ctx = SSL_CTX_new(NTLS_client_method());
	} else {
		ctx = SSL_CTX_new(TLS_client_method());
	}
	if (!ctx) {
		res->rc = -1;
		drain_err_queue(res->err_msg, sizeof(res->err_msg));
		if (res->err_msg[0] == '\0') {
			snprintf(res->err_msg, sizeof(res->err_msg), "SSL_CTX_new failed");
		}
		goto cleanup;
	}

	// Trust store setup (fail closed on any CA load or default-store failure)
	if (ca_pem != NULL && ca_pem_len > 0) {
		if (!load_ca_pem_into_ctx(ctx, ca_pem, ca_pem_len, res->err_msg, sizeof(res->err_msg))) {
			res->rc = -2;
			goto cleanup;
		}
	} else {
		if (load_default_system_ca_into_ctx(ctx) != 1) {
			res->rc = -2;
			snprintf(res->err_msg, sizeof(res->err_msg), "default_ca_store_load_failed");
			drain_err_queue(NULL, 0);
			goto cleanup;
		}
	}

	if (mode == UPDATETLS_MODE_TLCP) {
		SSL_CTX_enable_ntls(ctx);
		SSL_CTX_enable_force_ntls(ctx);
		// Strict mode enforces NTLS keyUsage during handshake; diagnostic mode observes first then reports violations explicitly (Codex P1-5)
		SSL_CTX_set_ntls_cert_key_usage_check(ctx, strict_verify ? 1 : 0);
		if (SSL_CTX_set_cipher_list(ctx, "ECC-SM2-SM4-GCM-SM3:ECC-SM2-SM4-CBC-SM3:ECDHE-SM2-SM4-GCM-SM3:ECDHE-SM2-SM4-CBC-SM3") != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed configuring TLCP cipher list");
			goto cleanup;
		}
	} else if (mode == UPDATETLS_MODE_RFC8998) {
		if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
			SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed setting TLS 1.3 protocol bounds");
			goto cleanup;
		}
		SSL_CTX_enable_sm_tls13_strict(ctx);
		const char *cs = (ciphersuites_override && ciphersuites_override[0] != '\0')
			? ciphersuites_override
			: "TLS_SM4_GCM_SM3:TLS_SM4_CCM_SM3";
		if (SSL_CTX_set_ciphersuites(ctx, cs) != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed configuring RFC 8998 ciphersuites");
			goto cleanup;
		}
		if (SSL_CTX_set1_groups_list(ctx, "curveSM2") != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed configuring curveSM2 group");
			goto cleanup;
		}
	} else if (mode == UPDATETLS_MODE_SM2PQC) {
		if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
			SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed setting TLS 1.3 protocol bounds");
			goto cleanup;
		}
		const char *cs = (ciphersuites_override && ciphersuites_override[0] != '\0')
			? ciphersuites_override
			: "TLS_SM4_GCM_SM3:TLS_SM4_CCM_SM3:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256";
		if (SSL_CTX_set_ciphersuites(ctx, cs) != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed configuring SM2+PQC ciphersuites");
			goto cleanup;
		}
		// Strictly offer ONLY curveSM2MLKEM768 so classical fallback cannot masquerade as hybrid PQC
		if (SSL_CTX_set1_groups_list(ctx, "curveSM2MLKEM768") != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed configuring curveSM2MLKEM768 group");
			goto cleanup;
		}
	} else {
		res->rc = -1;
		snprintf(res->err_msg, sizeof(res->err_msg), "invalid probe mode");
		goto cleanup;
	}

	// Strict mode aborts handshake on peer verification failure; diagnostic mode completes handshake
	// to inspect negotiated cipher/group/certs, then runs independent X509_STORE_CTX verification on EVERY cert.
	SSL_CTX_set_verify(ctx, strict_verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);

	ssl = SSL_new(ctx);
	if (!ssl) {
		res->rc = -1;
		snprintf(res->err_msg, sizeof(res->err_msg), "SSL_new failed");
		goto cleanup;
	}

	if (sni != NULL && sni[0] != '\0') {
		if (SSL_set_tlsext_host_name(ssl, sni) != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "SSL_set_tlsext_host_name failed");
			goto cleanup;
		}
	}
	if (verify_name != NULL && verify_name[0] != '\0') {
		X509_VERIFY_PARAM *vparam = SSL_get0_param(ssl);
		if (!vparam) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "SSL_get0_param failed");
			goto cleanup;
		}
		int ok = verify_is_ip
			? X509_VERIFY_PARAM_set1_ip_asc(vparam, verify_name)
			: X509_VERIFY_PARAM_set1_host(vparam, verify_name, 0);
		if (ok != 1) {
			res->rc = -1;
			snprintf(res->err_msg, sizeof(res->err_msg), "failed setting verification identity");
			goto cleanup;
		}
	}

	if (SSL_set_fd(ssl, fd) != 1) {
		res->rc = -1;
		snprintf(res->err_msg, sizeof(res->err_msg), "SSL_set_fd failed");
		goto cleanup;
	}

	// Absolute monotonic deadline poll loop around SSL_connect (same OS thread for SSL_get_error — Codex P1-2, P2-5 & P2-9)
	for (;;) {
		int pre_chk = check_cancel_or_deadline(cancel_fd, deadline_ms);
		if (pre_chk != 0) {
			res->rc = pre_chk;
			snprintf(res->err_msg, sizeof(res->err_msg), pre_chk == -4 ? "handshake canceled" : "handshake deadline exceeded");
			goto cleanup;
		}
		ERR_clear_error();
		int hrc = SSL_connect(ssl);
		if (hrc == 1) {
			int post_chk = check_cancel_or_deadline(cancel_fd, deadline_ms);
			if (post_chk != 0) {
				res->rc = post_chk;
				snprintf(res->err_msg, sizeof(res->err_msg), post_chk == -4 ? "handshake canceled" : "handshake deadline exceeded");
				goto cleanup;
			}
			break;
		}
		int ssl_err = SSL_get_error(ssl, hrc);
		short events = 0;
		if (ssl_err == SSL_ERROR_WANT_READ) {
			events = POLLIN;
		} else if (ssl_err == SSL_ERROR_WANT_WRITE) {
			events = POLLOUT;
		} else if (ssl_err == SSL_ERROR_ZERO_RETURN) {
			res->rc = -3;
			snprintf(res->err_msg, sizeof(res->err_msg), "peer closed connection during handshake");
			goto cleanup;
		} else if (ssl_err == SSL_ERROR_SYSCALL) {
			int saved_errno = errno;
			res->rc = -3;
			drain_err_queue(res->err_msg, sizeof(res->err_msg));
			if (res->err_msg[0] == '\0') {
				if (saved_errno != 0) {
					snprintf(res->err_msg, sizeof(res->err_msg), "handshake syscall error (errno=%d)", saved_errno);
				} else {
					snprintf(res->err_msg, sizeof(res->err_msg), "unexpected EOF during handshake");
				}
			}
			goto cleanup;
		} else {
			res->rc = -3;
			drain_err_queue(res->err_msg, sizeof(res->err_msg));
			if (res->err_msg[0] == '\0') {
				snprintf(res->err_msg, sizeof(res->err_msg), "handshake failed (ssl_err=%d)", ssl_err);
			}
			goto cleanup;
		}

		int64_t rem = deadline_ms - monotonic_ms();
		if (rem <= 0) {
			res->rc = -5;
			snprintf(res->err_msg, sizeof(res->err_msg), "handshake deadline exceeded");
			goto cleanup;
		}

		struct pollfd pfds[2];
		nfds_t nfds = 1;
		pfds[0].fd = fd;
		pfds[0].events = events;
		pfds[0].revents = 0;
		if (cancel_fd >= 0) {
			pfds[1].fd = cancel_fd;
			pfds[1].events = POLLIN;
			pfds[1].revents = 0;
			nfds = 2;
		}

		int prc = poll(pfds, nfds, (int)rem);
		if (prc < 0) {
			if (errno == EINTR) {
				continue;
			}
			res->rc = -3;
			snprintf(res->err_msg, sizeof(res->err_msg), "poll failed (errno=%d)", errno);
			goto cleanup;
		}
		if (prc == 0) {
			res->rc = -5;
			snprintf(res->err_msg, sizeof(res->err_msg), "handshake deadline exceeded");
			goto cleanup;
		}
		if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
			res->rc = -4;
			snprintf(res->err_msg, sizeof(res->err_msg), "handshake canceled");
			goto cleanup;
		}
	}

	// Handshake succeeded: extract protocol, cipher, group, peer signature, and certificates
	const char *pver = SSL_get_version(ssl);
	if (pver) {
		snprintf(res->proto_ver, sizeof(res->proto_ver), "%s", pver);
	}
	const char *cname = SSL_get_cipher_name(ssl);
	if (cname) {
		snprintf(res->cipher, sizeof(res->cipher), "%s", cname);
	}
	int gid = SSL_get_negotiated_group(ssl);
	if (gid != NID_undef) {
		const char *gname = SSL_group_to_name(ssl, gid);
		if (gname && gname[0] != '\0') {
			snprintf(res->group, sizeof(res->group), "%s", gname);
		}
	}
	const char *sig_name = NULL;
	if (SSL_get0_peer_signature_name(ssl, &sig_name) == 1 && sig_name && sig_name[0] != '\0') {
		snprintf(res->peer_sig, sizeof(res->peer_sig), "%s", sig_name);
	}

	STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl); // borrowed
	res->cert_count = chain ? sk_X509_num(chain) : 0;
	X509_STORE *store = SSL_CTX_get_cert_store(ctx); // borrowed

	if (mode == UPDATETLS_MODE_TLCP) {
		// Borrowed pointers — MUST NOT be X509_free'd
		X509 *sign_cert = SSL_get0_peer_sign_certificate_ntls(ssl);
		X509 *enc_cert = SSL_get0_peer_enc_certificate_ntls(ssl);
		if (sign_cert != NULL) {
			populate_cert_info(sign_cert, 0, store, chain, verify_name, verify_is_ip, &res->sign_cert);
		} else {
			snprintf(res->sign_cert.verify_err, sizeof(res->sign_cert.verify_err), "missing peer signing certificate");
		}
		if (enc_cert != NULL) {
			populate_cert_info(enc_cert, 1, store, chain, verify_name, verify_is_ip, &res->enc_cert);
		} else {
			snprintf(res->enc_cert.verify_err, sizeof(res->enc_cert.verify_err), "missing peer encryption certificate");
		}

		// Both sign AND enc certificates MUST independently verify (Codex P0-1)
		if (res->sign_cert.present && res->enc_cert.present && res->sign_cert.verified && res->enc_cert.verified) {
			res->cert_verified = 1;
		} else {
			res->cert_verified = 0;
			if (!res->sign_cert.verified && !res->enc_cert.verified) {
				snprintf(res->verify_err, sizeof(res->verify_err), "sign: %s; enc: %s", res->sign_cert.verify_err, res->enc_cert.verify_err);
			} else if (!res->sign_cert.verified) {
				snprintf(res->verify_err, sizeof(res->verify_err), "sign cert: %s", res->sign_cert.verify_err);
			} else {
				snprintf(res->verify_err, sizeof(res->verify_err), "enc cert: %s", res->enc_cert.verify_err);
			}
		}
	} else {
		// Owned pointer — freed in cleanup:
		owned_leaf = SSL_get1_peer_certificate(ssl);
		if (owned_leaf != NULL) {
			populate_cert_info(owned_leaf, 2, store, chain, verify_name, verify_is_ip, &res->leaf_cert);
			long ssl_vres = SSL_get_verify_result(ssl);
			if (res->leaf_cert.verified && ssl_vres == X509_V_OK) {
				res->cert_verified = 1;
			} else {
				res->cert_verified = 0;
				if (res->leaf_cert.verify_err[0] != '\0') {
					snprintf(res->verify_err, sizeof(res->verify_err), "%s", res->leaf_cert.verify_err);
				} else {
					const char *vmsg = X509_verify_cert_error_string(ssl_vres);
					snprintf(res->verify_err, sizeof(res->verify_err), "%s", vmsg ? vmsg : "certificate verification failed");
				}
			}
		} else {
			res->cert_verified = 0;
			snprintf(res->verify_err, sizeof(res->verify_err), "no peer certificate presented");
		}
	}

	res->rc = 0;

cleanup:
	if (owned_leaf != NULL) {
		X509_free(owned_leaf);
	}
	// Omit blocking SSL_shutdown on probe sockets so slow peers cannot stall cleanup (Codex P1-2)
	if (ssl != NULL) {
		SSL_free(ssl);
	}
	if (ctx != NULL) {
		SSL_CTX_free(ctx);
	}
	drain_err_queue(NULL, 0);
}
*/
import "C"

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// TongsuoCGOEnabled reports that this binary was compiled with full CGO/Tongsuo 8.5.0 support.
func TongsuoCGOEnabled() bool {
	return true
}

// TongsuoLibraryVersion returns the linked Tongsuo library version string (e.g. "Tongsuo 8.5.0").
func TongsuoLibraryVersion() string {
	return C.GoString(C.updatetls_tongsuo_version_str())
}

// ProbeTLCP performs a GB/T 38636 TLCP 1.1 cryptographic handshake using Tongsuo's NTLS_client_method().
func ProbeTLCP(ctx context.Context, dialHost, serverName string, port int) TLCPObservation {
	return ProbeWithOptions(ctx, ProbeOptions{
		DialHost:   dialHost,
		ServerName: serverName,
		Port:       port,
		Mode:       ModeTLCP,
	})
}

func decodeKeyUsageMask(present bool, mask uint32) []string {
	if !present {
		return nil
	}
	type bit struct {
		flag uint32
		name string
	}
	bits := []bit{
		{C.KU_DIGITAL_SIGNATURE, "digitalSignature"},
		{C.KU_NON_REPUDIATION, "nonRepudiation"},
		{C.KU_KEY_ENCIPHERMENT, "keyEncipherment"},
		{C.KU_DATA_ENCIPHERMENT, "dataEncipherment"},
		{C.KU_KEY_AGREEMENT, "keyAgreement"},
		{C.KU_KEY_CERT_SIGN, "keyCertSign"},
		{C.KU_CRL_SIGN, "cRLSign"},
		{C.KU_ENCIPHER_ONLY, "encipherOnly"},
		{C.KU_DECIPHER_ONLY, "decipherOnly"},
	}
	var out []string
	for _, b := range bits {
		if mask&b.flag != 0 {
			out = append(out, b.name)
		}
	}
	return out
}

func convertCertInfo(role string, info *C.updatetls_cert_info) *CertSummary {
	if info == nil || info.present == 0 {
		return nil
	}
	return &CertSummary{
		Role:          role,
		Subject:       SanitizePeerText(C.GoString(&info.subject[0]), 256),
		Issuer:        SanitizePeerText(C.GoString(&info.issuer[0]), 256),
		PublicKeyAlg:  SanitizePeerText(C.GoString(&info.pubkey_alg[0]), 64),
		KeyUsage:      decodeKeyUsageMask(info.ku_present != 0, uint32(info.ku_mask)),
		KeyUsageValid: info.ku_valid != 0,
		Verified:      info.verified != 0,
		VerifyError:   SanitizePeerText(C.GoString(&info.verify_err[0]), 192),
		NotBefore:     SanitizePeerText(C.GoString(&info.not_before[0]), 32),
		NotAfter:      SanitizePeerText(C.GoString(&info.not_after[0]), 32),
	}
}

// ProbeWithOptions runs a bounded GB/T 38636 TLCP 1.1, IETF RFC 8998, or Tongsuo 8.5.0
// curveSM2MLKEM768 hybrid PQC cryptographic handshake with independent certificate verification.
func ProbeWithOptions(ctx context.Context, opts ProbeOptions) TLCPObservation {
	mode, ok := NormalizeMode(opts.Mode)
	if !ok {
		return TLCPObservation{
			Schema:         "updatetls.tlcp.v1",
			Mode:           opts.Mode,
			AdapterMode:    "cgo-tongsuo-ntls",
			TongsuoVersion: TongsuoLibraryVersion(),
			Status:         "probe_failed",
			Error:          fmt.Sprintf("unsupported GM/T probe mode %q (allowed: tlcp, rfc8998, sm2-pqc)", opts.Mode),
			Summary:        "Invalid GM/T probe mode.",
		}
	}

	dialHost := opts.DialHost
	if opts.PinnedIP.IsValid() {
		dialHost = opts.PinnedIP.String()
	}
	sni, verifyName, verifyIsIP := ResolveSNIAndVerify(opts)
	addr := net.JoinHostPort(dialHost, strconv.Itoa(opts.Port))

	obs := TLCPObservation{
		Schema:         "updatetls.tlcp.v1",
		Mode:           mode,
		Target:         addr,
		Host:           verifyName,
		Port:           opts.Port,
		AdapterMode:    "cgo-tongsuo-ntls",
		TongsuoVersion: TongsuoLibraryVersion(),
		StrictVerify:   opts.StrictVerify,
	}

	// Load optional CA bundle once via memory BIO (zero filesystem path leakage — Codex P1-7)
	caPEM := opts.CAPEM
	if len(caPEM) == 0 && opts.CAFile != "" {
		var caErr error
		caPEM, caErr = LoadCABundle(opts.CAFile)
		if caErr != nil {
			obs.Status = "probe_failed"
			obs.Error = caErr.Error()
			obs.Summary = fmt.Sprintf("Failed loading supplied CA bundle: %s", caErr.Error())
			return obs
		}
	}
	obs.CAFileUsed = len(caPEM) > 0

	deadline := time.Now().Add(4 * time.Second)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(deadline) {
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
		obs.HandshakeMs = time.Since(start).Milliseconds()
		obs.Error = "context deadline exceeded before handshake"
		obs.Summary = fmt.Sprintf("Deadline exceeded before Tongsuo %s handshake on %s.", mode, addr)
		return obs
	}

	// Cancellation wake-up pipe so ctx.Done() interrupts poll() in C immediately (fail closed if pipe fails — Codex P1-2 & P2-6)
	cancelRd, cancelWr, pipeErr := os.Pipe()
	if pipeErr != nil {
		obs.Status = "probe_failed"
		obs.HandshakeMs = time.Since(start).Milliseconds()
		obs.Error = "cancel_pipe_alloc_failed"
		obs.Summary = "Failed allocating cancellation wake-up pipe before Tongsuo handshake."
		return obs
	}
	cancelFD := C.int(cancelRd.Fd())
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = cancelWr.Close()
		case <-doneCh:
			_ = cancelWr.Close()
		}
	}()
	defer func() {
		close(doneCh)
		_ = cancelRd.Close()
	}()

	var cMode C.int
	switch mode {
	case ModeTLCP:
		cMode = C.UPDATETLS_MODE_TLCP
	case ModeRFC8998:
		cMode = C.UPDATETLS_MODE_RFC8998
	case ModeSM2PQC:
		cMode = C.UPDATETLS_MODE_SM2PQC
	}

	var cSNI *C.char
	if sni != "" {
		cSNI = C.CString(sni)
		defer C.free(unsafe.Pointer(cSNI))
	}
	var cVerifyName *C.char
	if verifyName != "" {
		cVerifyName = C.CString(verifyName)
		defer C.free(unsafe.Pointer(cVerifyName))
	}
	var cCS *C.char
	if opts.CipherSuites != "" {
		cCS = C.CString(opts.CipherSuites)
		defer C.free(unsafe.Pointer(cCS))
	}
	var cCAPEM *C.char
	var cCAPEMLen C.int
	if len(caPEM) > 0 {
		cCAPEM = (*C.char)(C.CBytes(caPEM))
		defer C.free(unsafe.Pointer(cCAPEM))
		cCAPEMLen = C.int(len(caPEM))
	}

	var cVerifyIsIP C.int
	if verifyIsIP {
		cVerifyIsIP = 1
	}
	var cStrict C.int
	if opts.StrictVerify {
		cStrict = 1
	}

	var cres C.updatetls_probe_result
	C.updatetls_tongsuo_probe(
		C.int(rawFile.Fd()),
		cancelFD,
		cMode,
		cSNI,
		cVerifyName,
		cVerifyIsIP,
		cCAPEM,
		cCAPEMLen,
		cStrict,
		cCS,
		C.int(remMs),
		&cres,
	)
	obs.HandshakeMs = time.Since(start).Milliseconds()

	if cres.rc != 0 {
		errText := SanitizePeerText(C.GoString(&cres.err_msg[0]), 256)
		lowErr := strings.ToLower(errText)
		obs.Error = errText
		switch {
		case cres.rc == -1 || cres.rc == -2 || cres.rc == -4 || cres.rc == -5 ||
			strings.Contains(lowErr, "timeout") || strings.Contains(lowErr, "timed out") ||
			strings.Contains(lowErr, "canceled") || strings.Contains(lowErr, "cancelled") ||
			strings.Contains(lowErr, "connection reset") || strings.Contains(lowErr, "broken pipe"):
			obs.Status = "probe_failed"
			obs.Summary = fmt.Sprintf("Tongsuo %s probe to %s failed: %s", mode, addr, errText)
		case strings.Contains(lowErr, "certificate verify failed") || strings.Contains(lowErr, "verify_cert"):
			obs.Status = "cert_verify_failed"
			obs.CertVerifyError = errText
			obs.Summary = fmt.Sprintf("Tongsuo %s handshake to %s failed certificate verification: %s", mode, addr, errText)
		default:
			switch mode {
			case ModeTLCP:
				obs.Status = "not_tlcp"
				obs.Summary = fmt.Sprintf("Tongsuo NTLS handshake to %s did not succeed: %s", addr, errText)
			case ModeRFC8998:
				obs.Status = "not_rfc8998"
				obs.Summary = fmt.Sprintf("Tongsuo RFC 8998 (TLS 1.3 SM2/SM4/SM3) handshake to %s did not succeed: %s", addr, errText)
			case ModeSM2PQC:
				obs.Status = "not_sm2_pqc"
				obs.Summary = fmt.Sprintf("Tongsuo curveSM2MLKEM768 hybrid PQC handshake to %s did not succeed: %s", addr, errText)
			}
		}
		return obs
	}

	obs.ProtocolVersion = SanitizePeerText(C.GoString(&cres.proto_ver[0]), 64)
	if mode == ModeTLCP {
		obs.ProtocolVersion = "TLCP 1.1 (0x0101)"
	}
	obs.CipherSuite = SanitizePeerText(C.GoString(&cres.cipher[0]), 128)
	obs.NegotiatedGroup = SanitizePeerText(C.GoString(&cres.group[0]), 64)
	obs.PeerSignatureAlg = SanitizePeerText(C.GoString(&cres.peer_sig[0]), 64)
	obs.DualCertCount = int(cres.cert_count)
	obs.CertVerified = cres.cert_verified == 1
	if !obs.CertVerified {
		obs.CertVerifyError = SanitizePeerText(C.GoString(&cres.verify_err[0]), 256)
	}

	switch mode {
	case ModeTLCP:
		obs.SignCert = convertCertInfo("sign", &cres.sign_cert)
		obs.EncCert = convertCertInfo("enc", &cres.enc_cert)
		if obs.CertVerified {
			obs.Status = "tlcp_full_handshake_verified"
			obs.Summary = fmt.Sprintf(
				"Verified full GB/T 38636 TLCP 1.1 handshake & independent SM2 dual-certificate chain via %s on %s (cipher=%s, certs=%d) in %dms.",
				obs.TongsuoVersion, addr, obs.CipherSuite, obs.DualCertCount, obs.HandshakeMs,
			)
		} else {
			obs.Status = "tlcp_handshake_unverified_cert"
			obs.Summary = fmt.Sprintf(
				"Completed GB/T 38636 TLCP 1.1 handshake via %s on %s (cipher=%s, certs=%d) in %dms, but dual-certificate verification FAILED (%s).",
				obs.TongsuoVersion, addr, obs.CipherSuite, obs.DualCertCount, obs.HandshakeMs, obs.CertVerifyError,
			)
		}

	case ModeRFC8998:
		obs.LeafCert = convertCertInfo("leaf", &cres.leaf_cert)
		if obs.NegotiatedGroup == "" {
			obs.NegotiatedGroup = "curveSM2"
		}
		if obs.CertVerified {
			obs.Status = "rfc8998_handshake_verified"
			obs.Summary = fmt.Sprintf(
				"Verified IETF RFC 8998 TLS 1.3 ShangMi handshake & certificate trust via %s on %s (cipher=%s, group=%s, sig=%s) in %dms.",
				obs.TongsuoVersion, addr, obs.CipherSuite, obs.NegotiatedGroup, obs.PeerSignatureAlg, obs.HandshakeMs,
			)
		} else {
			obs.Status = "rfc8998_handshake_unverified_cert"
			obs.Summary = fmt.Sprintf(
				"Completed IETF RFC 8998 TLS 1.3 ShangMi handshake via %s on %s (cipher=%s, group=%s) in %dms, but peer certificate FAILED verification (%s).",
				obs.TongsuoVersion, addr, obs.CipherSuite, obs.NegotiatedGroup, obs.HandshakeMs, obs.CertVerifyError,
			)
		}

	case ModeSM2PQC:
		obs.LeafCert = convertCertInfo("leaf", &cres.leaf_cert)
		if !strings.EqualFold(obs.NegotiatedGroup, "curveSM2MLKEM768") {
			obs.Status = "not_sm2_pqc"
			obs.IsHybridPQC = false
			obs.Summary = fmt.Sprintf(
				"Handshake completed on %s but negotiated group %q is not curveSM2MLKEM768.",
				addr, obs.NegotiatedGroup,
			)
			return obs
		}
		obs.IsHybridPQC = true
		if obs.CertVerified {
			obs.Status = "sm2_pqc_handshake_verified"
			obs.Summary = fmt.Sprintf(
				"Verified Tongsuo hybrid GM+PQC TLS 1.3 handshake (non-RFC-8998) via %s on %s (group=%s, cipher=%s, sig=%s) in %dms.",
				obs.TongsuoVersion, addr, obs.NegotiatedGroup, obs.CipherSuite, obs.PeerSignatureAlg, obs.HandshakeMs,
			)
		} else {
			obs.Status = "sm2_pqc_handshake_unverified_cert"
			obs.Summary = fmt.Sprintf(
				"Completed Tongsuo hybrid GM+PQC TLS 1.3 handshake (non-RFC-8998) via %s on %s (group=%s, cipher=%s) in %dms, but peer certificate FAILED verification (%s).",
				obs.TongsuoVersion, addr, obs.NegotiatedGroup, obs.CipherSuite, obs.HandshakeMs, obs.CertVerifyError,
			)
		}
	}

	return obs
}

// ProbeAllModes executes TLCP 1.1, RFC 8998, and curveSM2MLKEM768 probes sequentially under a shared CA bundle and deadline.
func ProbeAllModes(ctx context.Context, opts ProbeOptions) GMProbeBundle {
	dialHost := opts.DialHost
	if opts.PinnedIP.IsValid() {
		dialHost = opts.PinnedIP.String()
	}
	_, verifyName, _ := ResolveSNIAndVerify(opts)

	// Load CA file once into memory so all 3 tracks share the exact bytes without re-opening the file
	sharedOpts := opts
	if len(sharedOpts.CAPEM) == 0 && sharedOpts.CAFile != "" {
		if pemBytes, err := LoadCABundle(sharedOpts.CAFile); err == nil {
			sharedOpts.CAPEM = pemBytes
			sharedOpts.CAFile = ""
		}
	}

	bundle := GMProbeBundle{
		Schema:         "updatetls.gm-bundle.v1",
		Target:         net.JoinHostPort(dialHost, strconv.Itoa(opts.Port)),
		Host:           verifyName,
		Port:           opts.Port,
		AdapterMode:    "cgo-tongsuo-ntls",
		TongsuoVersion: TongsuoLibraryVersion(),
		CAFileUsed:     len(sharedOpts.CAPEM) > 0,
		StrictVerify:   opts.StrictVerify,
	}

	o1 := sharedOpts
	o1.Mode = ModeTLCP
	r1 := ProbeWithOptions(ctx, o1)
	bundle.TLCP = &r1

	o2 := sharedOpts
	o2.Mode = ModeRFC8998
	r2 := ProbeWithOptions(ctx, o2)
	bundle.RFC8998 = &r2

	o3 := sharedOpts
	o3.Mode = ModeSM2PQC
	r3 := ProbeWithOptions(ctx, o3)
	bundle.SM2PQC = &r3
	return bundle
}
