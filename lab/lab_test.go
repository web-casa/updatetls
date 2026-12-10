package lab

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/updatetls/updatetls/engine/pkg/recipe"
)

func TestUpdateTLSLabRecipes(t *testing.T) {
	if os.Getenv("RUN_UPDATETLS_LAB") != "1" {
		t.Skip("Set RUN_UPDATETLS_LAB=1 to run Docker testcontainers-go UpdateTLS Lab verification")
	}

	ctx := context.Background()
	certPEM, keyPEM := generateSelfSignedP384(t)
	commit := gitShortCommit()
	now := time.Now().UTC().Format(time.RFC3339)

	var (
		mu        sync.Mutex
		results   []VerifiedRecipeEntry
		anyFailed bool
	)
	record := func(entries ...VerifiedRecipeEntry) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, entries...)
	}
	markFail := func() {
		mu.Lock()
		defer mu.Unlock()
		anyFailed = true
	}

	// Nested group guarantees ALL t.Parallel() container subtests finish BEFORE aggregation/publish (Codex P1-8).
	t.Run("parallel_matrix", func(t *testing.T) {
		// 1. Alpine Nginx (OpenSSL 3.5+): 4 policies + real reload rollback
		t.Run("Alpine_Nginx_All4Policies", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_NGINX_PQC_IMAGE", "nginx:1.28-alpine")
			entries := runNginxPositiveMatrix(t, ctx, img, "alpine-3-24", []string{"pqc-preferred", "modern", "compatible", "pqc-required"}, certPEM, keyPEM, now, commit)
			record(entries...)
		})

		// 2. Debian 13 Trixie Nginx (OpenSSL 3.5.5): pqc-preferred + pqc-required + real rollback
		t.Run("Debian13_Nginx_Trixie", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_NGINX_TRIXIE_IMAGE", "nginx:1.28-trixie")
			entries := runNginxPositiveMatrix(t, ctx, img, "debian-13", []string{"pqc-preferred", "pqc-required"}, certPEM, keyPEM, now, commit)
			record(entries...)
		})

		// 3. Debian 12 Bookworm Nginx Negative Crash Guard (control baseline first!)
		t.Run("Debian12_Nginx_CrashGuard", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_NGINX_BOOKWORM_IMAGE", "nginx:1.28-bookworm")
			ctrlRecipe := mustRenderActionable(t, "debian-12", "nginx", "pqc-preferred")
			baseConf := `events {}
http {
  server {
    listen 8443 ssl;
    server_name lab.updatetls.test;
    ssl_certificate /etc/nginx/lab.crt;
    ssl_certificate_key /etc/nginx/lab.key;
    include /etc/nginx/conf.d/pqc-tls.conf;
    location / { return 200 "ok\n"; }
  }
}
`
			badDropIn := "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image: img,
					Cmd:   []string{"sleep", "60"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/etc/nginx/lab.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/etc/nginx/lab.key", FileMode: 0o600},
						{Reader: strings.NewReader(baseConf), ContainerFilePath: "/etc/nginx/nginx.conf", FileMode: 0o644},
						{Reader: strings.NewReader(ctrlRecipe.Artifact.Content), ContainerFilePath: "/etc/nginx/conf.d/pqc-tls.conf", FileMode: 0o644},
					},
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			if cCtrl, outCtrl := execText(ctx, ctr, "nginx", "-t"); cCtrl != 0 {
				t.Fatalf("classical control nginx -t failed unexpectedly: %s", outCtrl)
			}
			mustWriteFileInContainer(t, ctx, ctr, "/etc/nginx/conf.d/pqc-tls.conf", badDropIn)
			cBad, outBad := execText(ctx, ctr, "nginx", "-t")
			if cBad == 0 {
				t.Fatalf("expected OpenSSL 3.0 nginx -t to fail on X25519MLKEM768, but succeeded: %s", outBad)
			}
			lowBad := strings.ToLower(outBad)
			if !strings.Contains(lowBad, "x25519mlkem768") && !strings.Contains(lowBad, "curve") {
				t.Fatalf("nginx -t failed for unexpected reason (not ML-KEM curve): %s", outBad)
			}

			_, nginxVOut := execText(ctx, ctr, "nginx", "-V")
			nginxVer := extractLineContaining(nginxVOut, "nginx version:")
			osslVer := extractLineContaining(nginxVOut, "built with OpenSSL")
			prov := inspectImageProvenance(ctx, ctr, img)
			record(VerifiedRecipeEntry{
				Key:             "debian-12|nginx|pqc-preferred",
				OS:              "debian-12",
				Service:         "nginx",
				Policy:          "pqc-preferred",
				Outcome:         "verified_crash_guard",
				Scope:           "container_image",
				Runner:          "testcontainers-go",
				ArtifactHash:    ctrlRecipe.ArtifactHash,
				RulesVersion:    ctrlRecipe.RulesVersion,
				ImageRef:        img,
				ImageID:         prov.ImageID,
				ImageDigest:     prov.ImageID,
				RepoDigest:      prov.RepoDigest,
				TestedPlatform:  prov.TestedPlatform,
				SoftwareVersion: nginxVer,
				OpenSSLVersion:  osslVer,
				Checks:          LabChecks{},
				CheckResults: map[string]LabCheckResult{
					"syntaxCheck": {Status: "pass", Observed: "control passed; ML-KEM rejected", Method: "control-then-inject"},
				},
				ControlCheck: &ControlCheck{
					ControlPassed:      true,
					ExpectedDiagnostic: "unknown curve / X25519MLKEM768",
					ObservedDiagnostic: extractLineContaining(outBad, "emerg"),
				},
				Notes:     "Controlled crash guard (" + img + "): safe classical artifact passes nginx -t; injecting X25519MLKEM768 fails with expected OpenSSL 3.0 curve error.",
				TestedAt:  now,
				GitCommit: commit,
			})
		})

		// 4. Alpine Apache HTTPD (OpenSSL 3.5+): pqc-preferred, modern, pqc-required + real graceful rollback
		t.Run("Alpine_Apache_OpenSSL35", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_APACHE_PQC_IMAGE", "httpd:2.4-alpine")
			pref := mustRenderActionable(t, "alpine-3-24", "apache-httpd", "pqc-preferred")
			mod := mustRenderActionable(t, "alpine-3-24", "apache-httpd", "modern")
			req := mustRenderActionable(t, "alpine-3-24", "apache-httpd", "pqc-required")
			backupDropIn := "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\nSSLOpenSSLConfCmd Curves X25519:secp384r1\n"

			sslVhost := `LoadModule ssl_module modules/mod_ssl.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
ServerName lab.updatetls.test
Listen 8443 https
<VirtualHost *:8443>
  ServerName lab.updatetls.test
  SSLEngine on
  SSLCertificateFile /usr/local/apache2/conf/lab.crt
  SSLCertificateKeyFile /usr/local/apache2/conf/lab.key
  Include /usr/local/apache2/conf/extra/pqc-ssl.conf
</VirtualHost>
`
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:        img,
					ExposedPorts: []string{"8443/tcp"},
					Entrypoint: []string{"sh", "-c", `
printf '\nInclude conf/extra/lab-https.conf\n' >> /usr/local/apache2/conf/httpd.conf
exec httpd-foreground
`},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/usr/local/apache2/conf/lab.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/usr/local/apache2/conf/lab.key", FileMode: 0o600},
						{Reader: strings.NewReader(sslVhost), ContainerFilePath: "/usr/local/apache2/conf/extra/lab-https.conf", FileMode: 0o644},
						{Reader: strings.NewReader(pref.Artifact.Content), ContainerFilePath: "/usr/local/apache2/conf/extra/pqc-ssl.conf", FileMode: 0o644},
					},
					WaitingFor: wait.ForListeningPort("8443/tcp").WithStartupTimeout(30 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			endpoint, err := ctr.PortEndpoint(ctx, "8443/tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			_, httpdV := execText(ctx, ctr, "httpd", "-v")
			apacheVer := extractLineContaining(httpdV, "Server version:")
			_, apkOssl := execText(ctx, ctr, "sh", "-c", "apk list -I libssl3 2>/dev/null | head -n 1")
			osslVer := strings.TrimSpace(apkOssl)
			if osslVer == "" {
				osslVer = "OpenSSL 3.5+ (Alpine libssl3)"
			}
			prov := inspectImageProvenance(ctx, ctr, img)

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID     string
				rec       *recipe.Result
				tls12Mode string
			}{
				{"pqc-preferred", pref, "accepted"},
				{"modern", mod, "rejected"},
				{"pqc-required", req, "rejected"},
			} {
				mustWriteFileInContainer(t, ctx, ctr, "/usr/local/apache2/conf/extra/pqc-ssl.conf", step.rec.Artifact.Content)
				if cT, outT := execText(ctx, ctr, "httpd", "-t"); cT != 0 {
					t.Fatalf("apache httpd -t failed on %s: %s", step.polID, outT)
				}
				if cR, outR := execText(ctx, ctr, "httpd", "-k", "graceful"); cR != 0 {
					t.Fatalf("apache graceful reload failed on %s: %s", step.polID, outR)
				}
				if err := waitForTLSReady(endpoint, func() bool {
					if step.polID == "pqc-required" {
						return probeTLS13Curve(endpoint, tls.X25519).IsTLSAlert
					}
					if step.tls12Mode == "rejected" {
						return probeTLS12(endpoint).IsTLSAlert
					}
					return probeTLS12(endpoint).Err == nil
				}, 8*time.Second); err != nil {
					t.Fatalf("apache %s transition failed: %v", step.polID, err)
				}
				pqcRes := probeTLS13Curve(endpoint, tls.X25519MLKEM768)
				if pqcRes.Err != nil || !strings.Contains(pqcRes.Curve, "X25519MLKEM768") {
					t.Fatalf("apache %s PQC failed: %+v", step.polID, pqcRes)
				}
				clsRes := probeTLS13Curve(endpoint, tls.X25519)
				if step.polID == "pqc-required" {
					if !clsRes.IsTLSAlert {
						t.Fatalf("apache pqc-required must reject X25519 with TLS alert, got %+v", clsRes)
					}
				} else if clsRes.Err != nil || clsRes.Curve != "X25519" {
					t.Fatalf("apache %s X25519 fallback failed: %+v", step.polID, clsRes)
				}
				t12 := probeTLS12(endpoint)
				if step.tls12Mode == "accepted" && (t12.Err != nil || t12.Version != tls.VersionTLS12) {
					t.Fatalf("apache %s expected TLS 1.2 accepted, got %+v", step.polID, t12)
				}
				if step.tls12Mode == "rejected" && !t12.IsTLSAlert {
					t.Fatalf("apache %s expected TLS 1.2 rejected with alert, got %+v", step.polID, t12)
				}

				checks, checkRes := makePassTLSCheckResults(step.polID, pqcRes.Curve, clsRes.Curve, step.tls12Mode, true)
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|apache-httpd|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "apache-httpd",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: apacheVer,
					OpenSSLVersion:  osslVer,
					NegotiatedGroup: pqcRes.Curve,
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact artifact mounted (" + img + "): verified httpd -t, " + step.polID + " policy assertions, and real httpd -k graceful rollback.",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}

			// Genuine rollback proof
			mustWriteFileInContainer(t, ctx, ctr, "/usr/local/apache2/conf/extra/pqc-ssl.conf", backupDropIn)
			if cT, outT := execText(ctx, ctr, "sh", "-c", "httpd -t && httpd -k graceful"); cT != 0 {
				t.Fatalf("apache rollback failed: %s", outT)
			}
			if err := waitForTLSReady(endpoint, func() bool {
				r := probeTLS13Curve(endpoint, tls.X25519)
				return r.Err == nil && r.Curve == "X25519"
			}, 8*time.Second); err != nil {
				t.Fatalf("apache post-rollback classical verification failed: %v", err)
			}
			record(localEntries...)
		})

		// 5. Debian 12 Apache Crash Guard (control baseline passes, ML-KEM fails AH02407)
		t.Run("Debian12_Apache_CrashGuard", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_APACHE_BOOKWORM_IMAGE", "httpd:2.4-bookworm")
			ctrl := mustRenderActionable(t, "debian-12", "apache-httpd", "pqc-preferred")
			sslVhost := `LoadModule ssl_module modules/mod_ssl.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
ServerName lab.updatetls.test
Listen 8443 https
<VirtualHost *:8443>
  ServerName lab.updatetls.test
  SSLEngine on
  SSLCertificateFile /usr/local/apache2/conf/lab.crt
  SSLCertificateKeyFile /usr/local/apache2/conf/lab.key
  Include /usr/local/apache2/conf/extra/pqc-ssl.conf
</VirtualHost>
`
			badDropIn := "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519\n"
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:      img,
					Entrypoint: []string{"sh", "-c", "printf '\\nInclude conf/extra/lab-https.conf\\n' >> /usr/local/apache2/conf/httpd.conf && sleep 60"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/usr/local/apache2/conf/lab.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/usr/local/apache2/conf/lab.key", FileMode: 0o600},
						{Reader: strings.NewReader(sslVhost), ContainerFilePath: "/usr/local/apache2/conf/extra/lab-https.conf", FileMode: 0o644},
						{Reader: strings.NewReader(ctrl.Artifact.Content), ContainerFilePath: "/usr/local/apache2/conf/extra/pqc-ssl.conf", FileMode: 0o644},
					},
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			// Control: classical artifact actually starts httpd and binds 8443 cleanly
			if cCtrl, outCtrl := execText(ctx, ctr, "sh", "-c", "httpd -t && httpd -k start && sleep 0.5 && httpd -k stop"); cCtrl != 0 {
				t.Fatalf("apache control startup failed: %s", outCtrl)
			}
			// Inject ONLY X25519MLKEM768: note `httpd -t` falsely passes, but actual startup fails with AH02407!
			mustWriteFileInContainer(t, ctx, ctr, "/usr/local/apache2/conf/extra/pqc-ssl.conf", badDropIn)
			cBad, outBad := execText(ctx, ctr, "sh", "-c", "httpd -DFOREGROUND 2>&1")
			if cBad == 0 {
				t.Fatalf("expected apache OpenSSL 3.0 startup to fail with AH02407 on X25519MLKEM768, succeeded: %s", outBad)
			}
			if !strings.Contains(outBad, "AH02407") {
				t.Fatalf("apache failed for unexpected reason (missing AH02407): %s", outBad)
			}
			_, httpdV := execText(ctx, ctr, "httpd", "-v")
			_, osslV := execText(ctx, ctr, "openssl", "version")
			prov := inspectImageProvenance(ctx, ctr, img)
			record(VerifiedRecipeEntry{
				Key:             "debian-12|apache-httpd|pqc-preferred",
				OS:              "debian-12",
				Service:         "apache-httpd",
				Policy:          "pqc-preferred",
				Outcome:         "verified_crash_guard",
				Scope:           "container_image",
				Runner:          "testcontainers-go",
				ArtifactHash:    ctrl.ArtifactHash,
				RulesVersion:    ctrl.RulesVersion,
				ImageRef:        img,
				ImageID:         prov.ImageID,
				ImageDigest:     prov.ImageID,
				RepoDigest:      prov.RepoDigest,
				TestedPlatform:  prov.TestedPlatform,
				SoftwareVersion: extractLineContaining(httpdV, "Server version:"),
				OpenSSLVersion:  strings.Split(osslV, "\n")[0],
				Checks:          LabChecks{},
				CheckResults: map[string]LabCheckResult{
					"syntaxCheck": {Status: "pass", Observed: "control passed; ML-KEM rejected with AH02407", Method: "control-then-inject"},
				},
				ControlCheck: &ControlCheck{
					ControlPassed:      true,
					ExpectedDiagnostic: "AH02407 / SSLOpenSSLConfCmd Groups",
					ObservedDiagnostic: extractLineContaining(outBad, "AH02407"),
				},
				Notes:     "Controlled crash guard (" + img + "): safe classical artifact passes httpd -t; injecting X25519MLKEM768 triggers AH02407 on OpenSSL 3.0.",
				TestedAt:  now,
				GitCommit: commit,
			})
		})

		// 6. Alpine HAProxy 3.2 (OpenSSL 3.5.10): master-worker -W reload across 3 policies + real SIGUSR2 rollback
		t.Run("Alpine_HAProxy32_OpenSSL35", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_HAPROXY_IMAGE", "haproxy:3.2-alpine")
			pref := mustRenderActionable(t, "alpine-3-24", "haproxy", "pqc-preferred")
			mod := mustRenderActionable(t, "alpine-3-24", "haproxy", "modern")
			req := mustRenderActionable(t, "alpine-3-24", "haproxy", "pqc-required")
			backupDropIn := "global\n  ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n  ssl-default-bind-curves X25519:secp384r1\n"

			combinedPEM := append(append([]byte{}, certPEM...), keyPEM...)
			baseCfg := `defaults
  mode http
  timeout connect 5s
  timeout client 10s
  timeout server 10s

frontend https_in
  bind *:8443 ssl crt /usr/local/etc/haproxy/lab.pem
  http-request return status 200 content-type text/plain string "ok\n"
`
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:        img,
					ExposedPorts: []string{"8443/tcp"},
					Entrypoint:   []string{"haproxy", "-W", "-db", "-f", "/usr/local/etc/haproxy/pqc-tls.cfg", "-f", "/usr/local/etc/haproxy/base.cfg"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(combinedPEM), ContainerFilePath: "/usr/local/etc/haproxy/lab.pem", FileMode: 0o644},
						{Reader: strings.NewReader(baseCfg), ContainerFilePath: "/usr/local/etc/haproxy/base.cfg", FileMode: 0o644},
						{Reader: strings.NewReader(pref.Artifact.Content), ContainerFilePath: "/usr/local/etc/haproxy/pqc-tls.cfg", FileMode: 0o644},
					},
					WaitingFor: wait.ForListeningPort("8443/tcp").WithStartupTimeout(30 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			endpoint, err := ctr.PortEndpoint(ctx, "8443/tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			_, hapV := execText(ctx, ctr, "haproxy", "-vv")
			hapVer := strings.Split(hapV, "\n")[0]
			osslVer := extractLineContaining(hapV, "Running on SSL library version")
			if osslVer == "" {
				osslVer = extractLineContaining(hapV, "Built with SSL library version")
			}
			if osslVer == "" {
				osslVer = extractLineContaining(hapV, "Built with OpenSSL version")
			}
			prov := inspectImageProvenance(ctx, ctr, img)

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID     string
				rec       *recipe.Result
				tls12Mode string
			}{
				{"pqc-preferred", pref, "accepted"},
				{"modern", mod, "rejected"},
				{"pqc-required", req, "rejected"},
			} {
				mustWriteFileInContainer(t, ctx, ctr, "/usr/local/etc/haproxy/pqc-tls.cfg", step.rec.Artifact.Content)
				if cC, outC := execText(ctx, ctr, "haproxy", "-c", "-f", "/usr/local/etc/haproxy/pqc-tls.cfg", "-f", "/usr/local/etc/haproxy/base.cfg"); cC != 0 {
					t.Fatalf("haproxy -c failed on %s: %s", step.polID, outC)
				}
				if cR, outR := execText(ctx, ctr, "kill", "-USR2", "1"); cR != 0 {
					t.Fatalf("haproxy master-worker reload failed on %s: %s", step.polID, outR)
				}
				if err := waitForTLSReady(endpoint, func() bool {
					if step.polID == "pqc-required" {
						return probeTLS13Curve(endpoint, tls.X25519).IsTLSAlert
					}
					if step.tls12Mode == "rejected" {
						return probeTLS12(endpoint).IsTLSAlert
					}
					return probeTLS12(endpoint).Err == nil
				}, 8*time.Second); err != nil {
					t.Fatalf("haproxy %s transition failed: %v", step.polID, err)
				}

				pqcRes := probeTLS13Curve(endpoint, tls.X25519MLKEM768)
				if pqcRes.Err != nil || !strings.Contains(pqcRes.Curve, "X25519MLKEM768") {
					t.Fatalf("haproxy %s PQC failed: %+v", step.polID, pqcRes)
				}
				clsRes := probeTLS13Curve(endpoint, tls.X25519)
				if step.polID == "pqc-required" {
					if !clsRes.IsTLSAlert {
						t.Fatalf("haproxy pqc-required must reject X25519 with TLS alert, got %+v", clsRes)
					}
				} else if clsRes.Err != nil || clsRes.Curve != "X25519" {
					t.Fatalf("haproxy %s X25519 fallback failed: %+v", step.polID, clsRes)
				}
				t12 := probeTLS12(endpoint)
				if step.tls12Mode == "accepted" && (t12.Err != nil || t12.Version != tls.VersionTLS12) {
					t.Fatalf("haproxy %s expected TLS 1.2 accepted, got %+v", step.polID, t12)
				}
				if step.tls12Mode == "rejected" && !t12.IsTLSAlert {
					t.Fatalf("haproxy %s expected TLS 1.2 rejected, got %+v", step.polID, t12)
				}

				checks, checkRes := makePassTLSCheckResults(step.polID, pqcRes.Curve, clsRes.Curve, step.tls12Mode, true)
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|haproxy|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "haproxy",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: hapVer,
					OpenSSLVersion:  osslVer,
					NegotiatedGroup: pqcRes.Curve,
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact artifact mounted (" + img + "): verified haproxy -c, " + step.polID + " policy assertions, and real SIGUSR2 master-worker rollback.",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}

			// Genuine master-worker rollback proof
			mustWriteFileInContainer(t, ctx, ctr, "/usr/local/etc/haproxy/pqc-tls.cfg", backupDropIn)
			if cR, outR := execText(ctx, ctr, "sh", "-c", "haproxy -c -f /usr/local/etc/haproxy/pqc-tls.cfg -f /usr/local/etc/haproxy/base.cfg && kill -USR2 1"); cR != 0 {
				t.Fatalf("haproxy rollback failed: %s", outR)
			}
			if err := waitForTLSReady(endpoint, func() bool {
				r := probeTLS13Curve(endpoint, tls.X25519)
				return r.Err == nil && r.Curve == "X25519"
			}, 8*time.Second); err != nil {
				t.Fatalf("haproxy post-rollback classical handshake failed: %v", err)
			}
			record(localEntries...)
		})

		// 7. Debian 12 HAProxy Crash Guard (control passes, X25519MLKEM768 rejected)
		t.Run("Debian12_HAProxy_CrashGuard", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_HAPROXY_BOOKWORM_IMAGE", "haproxy:2.8-bookworm")
			ctrl := mustRenderActionable(t, "debian-12", "haproxy", "pqc-preferred")
			combinedPEM := append(append([]byte{}, certPEM...), keyPEM...)
			baseCfg := `defaults
  mode http
  timeout connect 5s
  timeout client 10s
  timeout server 10s

frontend https_in
  bind *:8443 ssl crt /usr/local/etc/haproxy/lab.pem
  http-request return status 200 content-type text/plain string "ok\n"
`
			badDropIn := "global\n  ssl-default-bind-options ssl-min-ver TLSv1.3\n  ssl-default-bind-curves X25519MLKEM768:X25519\n"
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:      img,
					Entrypoint: []string{"sh", "-c", "sleep 60"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(combinedPEM), ContainerFilePath: "/usr/local/etc/haproxy/lab.pem", FileMode: 0o644},
						{Reader: strings.NewReader(baseCfg), ContainerFilePath: "/usr/local/etc/haproxy/base.cfg", FileMode: 0o644},
						{Reader: strings.NewReader(ctrl.Artifact.Content), ContainerFilePath: "/usr/local/etc/haproxy/pqc-tls.cfg", FileMode: 0o644},
					},
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			if cCtrl, outCtrl := execText(ctx, ctr, "haproxy", "-c", "-f", "/usr/local/etc/haproxy/pqc-tls.cfg", "-f", "/usr/local/etc/haproxy/base.cfg"); cCtrl != 0 {
				t.Fatalf("haproxy control check failed: %s", outCtrl)
			}
			mustWriteFileInContainer(t, ctx, ctr, "/usr/local/etc/haproxy/pqc-tls.cfg", badDropIn)
			cBad, outBad := execText(ctx, ctr, "haproxy", "-c", "-f", "/usr/local/etc/haproxy/pqc-tls.cfg", "-f", "/usr/local/etc/haproxy/base.cfg")
			if cBad == 0 {
				t.Fatalf("expected OpenSSL 3.0 haproxy -c to fail on X25519MLKEM768, succeeded: %s", outBad)
			}
			lowBad := strings.ToLower(outBad)
			if !strings.Contains(lowBad, "curve") && !strings.Contains(lowBad, "x25519mlkem768") && !strings.Contains(lowBad, "ssl") {
				t.Fatalf("haproxy failed for unexpected reason: %s", outBad)
			}
			_, hapV := execText(ctx, ctr, "haproxy", "-vv")
			prov := inspectImageProvenance(ctx, ctr, img)
			record(VerifiedRecipeEntry{
				Key:             "debian-12|haproxy|pqc-preferred",
				OS:              "debian-12",
				Service:         "haproxy",
				Policy:          "pqc-preferred",
				Outcome:         "verified_crash_guard",
				Scope:           "container_image",
				Runner:          "testcontainers-go",
				ArtifactHash:    ctrl.ArtifactHash,
				RulesVersion:    ctrl.RulesVersion,
				ImageRef:        img,
				ImageID:         prov.ImageID,
				ImageDigest:     prov.ImageID,
				RepoDigest:      prov.RepoDigest,
				TestedPlatform:  prov.TestedPlatform,
				SoftwareVersion: strings.Split(hapV, "\n")[0],
				OpenSSLVersion:  extractLineContaining(hapV, "Running on OpenSSL version"),
				Checks:          LabChecks{},
				CheckResults: map[string]LabCheckResult{
					"syntaxCheck": {Status: "pass", Observed: "control passed; ML-KEM rejected", Method: "control-then-inject"},
				},
				ControlCheck: &ControlCheck{
					ControlPassed:      true,
					ExpectedDiagnostic: "unable to set TLS 1.3 curves / X25519MLKEM768",
					ObservedDiagnostic: extractLineContaining(outBad, "ALERT"),
				},
				Notes:     "Controlled crash guard (" + img + "): safe classical artifact passes haproxy -c; injecting X25519MLKEM768 fails on OpenSSL 3.0.",
				TestedAt:  now,
				GitCommit: commit,
			})
		})

		// 8. Alpine PostgreSQL 18: conf.d exact artifact mount + STARTTLS & Direct ALPN + 3 policies + real pg_reload_conf rollback
		t.Run("Alpine_PostgreSQL18_SSLGroups", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_POSTGRES_IMAGE", "postgres:18-alpine")
			pref := mustRenderActionable(t, "alpine-3-24", "postgresql", "pqc-preferred")
			mod := mustRenderActionable(t, "alpine-3-24", "postgresql", "modern")
			req := mustRenderActionable(t, "alpine-3-24", "postgresql", "pqc-required")
			backupDropIn := "ssl = on\nssl_min_protocol_version = 'TLSv1.2'\nssl_groups = 'X25519:prime256v1'\n"

			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:        img,
					ExposedPorts: []string{"5432/tcp"},
					Env: map[string]string{
						"POSTGRES_PASSWORD": "lab-ephemeral-password",
					},
					Entrypoint: []string{"sh", "-c", `
mkdir -p /etc/pg-lab/conf.d /docker-entrypoint-initdb.d
cp /tmp/pg.crt /etc/pg-lab/lab.crt
cp /tmp/pg.key /etc/pg-lab/lab.key
cp /tmp/pqc-tls.conf /etc/pg-lab/conf.d/pqc-tls.conf
cat <<'EOF' > /docker-entrypoint-initdb.d/00-lab-ssl.sh
#!/bin/sh
set -eu
cat <<'PGCONF' >> "$PGDATA/postgresql.conf"
ssl_cert_file = '/etc/pg-lab/lab.crt'
ssl_key_file = '/etc/pg-lab/lab.key'
include_dir = '/etc/pg-lab/conf.d'
PGCONF
EOF
chmod +x /docker-entrypoint-initdb.d/00-lab-ssl.sh
chown -R postgres:postgres /etc/pg-lab
chmod 600 /etc/pg-lab/lab.key
exec docker-entrypoint.sh postgres
`},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/tmp/pg.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/tmp/pg.key", FileMode: 0o644},
						{Reader: strings.NewReader(pref.Artifact.Content), ContainerFilePath: "/tmp/pqc-tls.conf", FileMode: 0o644},
					},
					WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(45 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			endpoint, err := ctr.PortEndpoint(ctx, "5432/tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			_, pgVer := execText(ctx, ctr, "postgres", "--version")
			_, osslVer := execText(ctx, ctr, "sh", "-c", "openssl version 2>/dev/null || apk list -I libssl3 2>/dev/null | head -n 1")
			prov := inspectImageProvenance(ctx, ctr, img)

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID     string
				rec       *recipe.Result
				tls12Mode string
			}{
				{"pqc-preferred", pref, "accepted"},
				{"modern", mod, "rejected"},
				{"pqc-required", req, "rejected"},
			} {
				mustWriteFileInContainer(t, ctx, ctr, "/etc/pg-lab/conf.d/pqc-tls.conf", step.rec.Artifact.Content)
				if cR, outR := execText(ctx, ctr, "sh", "-c", `chown postgres:postgres /etc/pg-lab/conf.d/pqc-tls.conf && psql -U postgres -tAc "SELECT pg_reload_conf();"`); cR != 0 || !strings.Contains(outR, "t") {
					t.Fatalf("pg_reload_conf failed on %s: code=%d out=%s", step.polID, cR, outR)
				}
				if err := waitForTLSReady(endpoint, func() bool {
					if step.polID == "pqc-required" {
						return probePostgresTLS(endpoint, false, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519}).IsTLSAlert
					}
					if step.tls12Mode == "rejected" {
						return probePostgresTLS(endpoint, false, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}).IsTLSAlert
					}
					return probePostgresTLS(endpoint, false, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}).Err == nil
				}, 8*time.Second); err != nil {
					_, showOut := execText(ctx, ctr, "psql", "-U", "postgres", "-c", "SHOW ssl; SHOW ssl_min_protocol_version; SHOW ssl_groups;")
					t12Dbg := probePostgresTLS(endpoint, false, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384})
					pqcDbg := probePostgresTLS(endpoint, false, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768})
					t.Fatalf("postgres %s transition failed: %v\nSHOW:\n%s\nt12=%+v pqc=%+v", step.polID, err, showOut, t12Dbg, pqcDbg)
				}

				// Verify BOTH SSLRequest STARTTLS and PostgreSQL 17+ Direct ALPN!
				pqcStart := probePostgresTLS(endpoint, false, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768})
				if pqcStart.Err != nil || !strings.Contains(pqcStart.Curve, "X25519MLKEM768") {
					t.Fatalf("postgres %s STARTTLS PQC failed: %+v", step.polID, pqcStart)
				}
				pqcDirect := probePostgresTLS(endpoint, true, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768})
				if pqcDirect.Err != nil || !strings.Contains(pqcDirect.Curve, "X25519MLKEM768") {
					t.Fatalf("postgres %s Direct ALPN PQC failed: %+v", step.polID, pqcDirect)
				}
				clsRes := probePostgresTLS(endpoint, false, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519})
				if step.polID == "pqc-required" {
					if !clsRes.IsTLSAlert {
						t.Fatalf("postgres pqc-required must reject X25519 with TLS alert, got %+v", clsRes)
					}
				} else if clsRes.Err != nil || clsRes.Curve != "X25519" {
					t.Fatalf("postgres %s X25519 fallback failed: %+v", step.polID, clsRes)
				}
				t12 := probePostgresTLS(endpoint, false, tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384})
				if step.tls12Mode == "accepted" && (t12.Err != nil || t12.Version != tls.VersionTLS12) {
					t.Fatalf("postgres %s expected TLS 1.2 accepted, got %+v", step.polID, t12)
				}
				if step.tls12Mode == "rejected" && !t12.IsTLSAlert {
					t.Fatalf("postgres %s expected TLS 1.2 rejected, got %+v", step.polID, t12)
				}

				checks, checkRes := makePassTLSCheckResults(step.polID, pqcStart.Curve, clsRes.Curve, step.tls12Mode, true)
				checkRes["pqcHandshake"] = LabCheckResult{Status: "pass", Observed: pqcStart.Curve + " (STARTTLS + Direct ALPN)", Method: "go-postgres-tls"}
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|postgresql|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "postgresql",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: strings.Split(pgVer, "\n")[0],
					OpenSSLVersion:  strings.Split(osslVer, "\n")[0],
					NegotiatedGroup: pqcStart.Curve,
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact conf.d artifact mounted (" + img + "): verified STARTTLS + Direct ALPN X25519MLKEM768, " + step.polID + " TLS 1.2/classical rules, and real pg_reload_conf() rollback.",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}

			// Genuine conf.d rollback proof
			mustWriteFileInContainer(t, ctx, ctr, "/etc/pg-lab/conf.d/pqc-tls.conf", backupDropIn)
			if cR, outR := execText(ctx, ctr, "sh", "-c", `chown postgres:postgres /etc/pg-lab/conf.d/pqc-tls.conf && psql -U postgres -tAc "SELECT pg_reload_conf();"`); cR != 0 || !strings.Contains(outR, "t") {
				t.Fatalf("postgres rollback reload failed: %s", outR)
			}
			if err := waitForTLSReady(endpoint, func() bool {
				r := probePostgresTLS(endpoint, false, tls.VersionTLS13, tls.VersionTLS13, []tls.CurveID{tls.X25519})
				return r.Err == nil && r.Curve == "X25519"
			}, 8*time.Second); err != nil {
				t.Fatalf("postgres post-rollback verification failed: %v", err)
			}
			record(localEntries...)
		})

		// 9. Debian 12 PostgreSQL 17 Crash Guard (control passes, ssl_groups fails cleanly)
		t.Run("Debian12_PostgreSQL17_CrashGuard", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_POSTGRES17_IMAGE", "postgres:17-bookworm")
			ctrl := mustRenderActionable(t, "debian-12", "postgresql", "pqc-preferred")
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:      img,
					Entrypoint: []string{"sh", "-c", "sleep 60"},
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			// Initialize an ephemeral PG 17 data dir so postgres -C validates real configuration parsing
			if cInit, outInit := execText(ctx, ctr, "sh", "-c", "mkdir -p /tmp/pg17 && chown postgres:postgres /tmp/pg17 && gosu postgres /usr/lib/postgresql/17/bin/initdb -D /tmp/pg17 >/dev/null"); cInit != 0 {
				t.Fatalf("PG 17 initdb failed: %s", outInit)
			}
			// Control: PG 17 accepts ssl_min_protocol_version
			if cCtrl, outCtrl := execText(ctx, ctr, "gosu", "postgres", "/usr/lib/postgresql/17/bin/postgres", "-D", "/tmp/pg17", "-C", "ssl_min_protocol_version", "-c", "ssl_min_protocol_version=TLSv1.2"); cCtrl != 0 {
				t.Fatalf("PG 17 control parameter check failed: %s", outCtrl)
			}
			// Inject: PG 17 rejects ssl_groups
			cBad, outBad := execText(ctx, ctr, "gosu", "postgres", "/usr/lib/postgresql/17/bin/postgres", "-D", "/tmp/pg17", "-C", "ssl_groups", "-c", "ssl_groups=X25519MLKEM768")
			if cBad == 0 {
				t.Fatalf("expected PG 17 to reject ssl_groups, but succeeded: %s", outBad)
			}
			if !strings.Contains(outBad, "unrecognized configuration parameter") || !strings.Contains(outBad, "ssl_groups") {
				t.Fatalf("PG 17 failed for unexpected reason: %s", outBad)
			}
			_, pgVer := execText(ctx, ctr, "postgres", "--version")
			_, osslVer := execText(ctx, ctr, "openssl", "version")
			prov := inspectImageProvenance(ctx, ctr, img)
			record(VerifiedRecipeEntry{
				Key:             "debian-12|postgresql|pqc-preferred",
				OS:              "debian-12",
				Service:         "postgresql",
				Policy:          "pqc-preferred",
				Outcome:         "verified_crash_guard",
				Scope:           "container_image",
				Runner:          "testcontainers-go",
				ArtifactHash:    ctrl.ArtifactHash,
				RulesVersion:    ctrl.RulesVersion,
				ImageRef:        img,
				ImageID:         prov.ImageID,
				ImageDigest:     prov.ImageID,
				RepoDigest:      prov.RepoDigest,
				TestedPlatform:  prov.TestedPlatform,
				SoftwareVersion: strings.Split(pgVer, "\n")[0],
				OpenSSLVersion:  strings.Split(osslVer, "\n")[0],
				Checks:          LabChecks{},
				CheckResults: map[string]LabCheckResult{
					"syntaxCheck": {Status: "pass", Observed: "control passed; ssl_groups rejected on PG 17", Method: "control-then-inject"},
				},
				ControlCheck: &ControlCheck{
					ControlPassed:      true,
					ExpectedDiagnostic: `unrecognized configuration parameter "ssl_groups"`,
					ObservedDiagnostic: extractLineContaining(outBad, "ssl_groups"),
				},
				Notes:     "Controlled crash guard (" + img + "): PG 17 accepts ssl_min_protocol_version control; injecting ssl_groups fails with unrecognized configuration parameter.",
				TestedAt:  now,
				GitCommit: commit,
			})
		})

		// 10. Alpine Caddy 2.10: pqc-preferred, modern, compatible + real caddy reload rollback
		t.Run("Alpine_Caddy_GoNative", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_CADDY_IMAGE", "caddy:2.10-alpine")
			pref := mustRenderActionable(t, "alpine-3-24", "caddy", "pqc-preferred")
			mod := mustRenderActionable(t, "alpine-3-24", "caddy", "modern")
			comp := mustRenderActionable(t, "alpine-3-24", "caddy", "compatible")
			backupSnippet := "protocols tls1.2 tls1.3\ncurves x25519 secp384r1\n"

			caddyfile := `{
  auto_https off
  admin localhost:2019
}
https://:8443 {
  tls /etc/caddy/lab.crt /etc/caddy/lab.key {
    import /etc/caddy/pqc-tls.caddy
  }
  respond "ok" 200
}
`
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:        img,
					ExposedPorts: []string{"8443/tcp"},
					Cmd:          []string{"caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/etc/caddy/lab.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/etc/caddy/lab.key", FileMode: 0o600},
						{Reader: strings.NewReader(caddyfile), ContainerFilePath: "/etc/caddy/Caddyfile", FileMode: 0o644},
						{Reader: strings.NewReader(pref.Artifact.Content), ContainerFilePath: "/etc/caddy/pqc-tls.caddy", FileMode: 0o644},
					},
					WaitingFor: wait.ForListeningPort("8443/tcp").WithStartupTimeout(30 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			endpoint, err := ctr.PortEndpoint(ctx, "8443/tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			_, caddyVer := execText(ctx, ctr, "caddy", "version")
			prov := inspectImageProvenance(ctx, ctr, img)

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID     string
				rec       *recipe.Result
				tls12Mode string
			}{
				{"pqc-preferred", pref, "accepted"},
				{"modern", mod, "rejected"},
				{"compatible", comp, "accepted"},
			} {
				mustWriteFileInContainer(t, ctx, ctr, "/etc/caddy/pqc-tls.caddy", step.rec.Artifact.Content)
				if cV, outV := execText(ctx, ctr, "caddy", "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"); cV != 0 {
					t.Fatalf("caddy validate failed on %s: %s", step.polID, outV)
				}
				if cR, outR := execText(ctx, ctr, "caddy", "reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"); cR != 0 {
					t.Fatalf("caddy reload failed on %s: %s", step.polID, outR)
				}
				if err := waitForTLSReady(endpoint, func() bool {
					if step.tls12Mode == "rejected" {
						return probeTLS12(endpoint).IsTLSAlert
					}
					return probeTLS12(endpoint).Err == nil
				}, 8*time.Second); err != nil {
					t.Fatalf("caddy %s transition failed: %v", step.polID, err)
				}
				pqcRes := probeTLS13Curve(endpoint, tls.X25519MLKEM768)
				if pqcRes.Err != nil || !strings.Contains(pqcRes.Curve, "X25519MLKEM768") {
					t.Fatalf("caddy %s PQC failed: %+v", step.polID, pqcRes)
				}
				clsRes := probeTLS13Curve(endpoint, tls.X25519)
				if clsRes.Err != nil || clsRes.Curve != "X25519" {
					t.Fatalf("caddy %s X25519 fallback failed: %+v", step.polID, clsRes)
				}
				checks, checkRes := makePassTLSCheckResults(step.polID, pqcRes.Curve, clsRes.Curve, step.tls12Mode, true)
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|caddy|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "caddy",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: strings.Split(caddyVer, "\n")[0],
					OpenSSLVersion:  "Go stdlib crypto/tls (independent of OS OpenSSL)",
					NegotiatedGroup: pqcRes.Curve,
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact artifact imported (" + img + "): verified caddy validate, " + step.polID + " TLS 1.2/PQC rules, and real caddy reload rollback.",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}

			mustWriteFileInContainer(t, ctx, ctr, "/etc/caddy/pqc-tls.caddy", backupSnippet)
			if cR, outR := execText(ctx, ctr, "caddy", "reload", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"); cR != 0 {
				t.Fatalf("caddy rollback failed: %s", outR)
			}
			if err := waitForTLSReady(endpoint, func() bool {
				r := probeTLS13Curve(endpoint, tls.X25519)
				return r.Err == nil && r.Curve == "X25519"
			}, 8*time.Second); err != nil {
				t.Fatalf("caddy post-rollback verification failed: %v", err)
			}
			record(localEntries...)
		})

		// 11. Traefik v3.6 (Go 1.26+): exact dynamic YAML artifact mounted across pqc-preferred, modern, pqc-required + real hot-reload rollback
		t.Run("Traefik_v36_GoNative_DynamicTLS", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_TRAEFIK_IMAGE", "traefik:v3.6")
			pref := mustRenderActionable(t, "alpine-3-24", "traefik", "pqc-preferred")
			mod := mustRenderActionable(t, "alpine-3-24", "traefik", "modern")
			req := mustRenderActionable(t, "alpine-3-24", "traefik", "pqc-required")
			backupDynamic := "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      curvePreferences: [\"X25519\", \"CurveP384\"]\n"

			staticCfg := `entryPoints:
  websecure:
    address: ":8443"
providers:
  file:
    directory: /etc/traefik/dynamic
    watch: true
`
			certsAndRouter := `tls:
  certificates:
    - certFile: /etc/traefik/lab.crt
      keyFile: /etc/traefik/lab.key
http:
  routers:
    lab-router:
      entryPoints:
        - websecure
      rule: "HostRegexp(` + "`.*`" + `)"
      service: noop@internal
      tls:
        options: default
`
			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:        img,
					ExposedPorts: []string{"8443/tcp"},
					Cmd:          []string{"--configFile=/etc/traefik/traefik.yml"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/etc/traefik/lab.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/etc/traefik/lab.key", FileMode: 0o600},
						{Reader: strings.NewReader(staticCfg), ContainerFilePath: "/etc/traefik/traefik.yml", FileMode: 0o644},
						{Reader: strings.NewReader(certsAndRouter), ContainerFilePath: "/etc/traefik/dynamic/00-router.yml", FileMode: 0o644},
						{Reader: strings.NewReader(pref.Artifact.Content), ContainerFilePath: "/etc/traefik/dynamic/pqc-tls.yml", FileMode: 0o644},
					},
					WaitingFor: wait.ForListeningPort("8443/tcp").WithStartupTimeout(30 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			endpoint, err := ctr.PortEndpoint(ctx, "8443/tcp", "")
			if err != nil {
				t.Fatal(err)
			}
			_, trkOut := execText(ctx, ctr, "traefik", "version")
			trkVer := "Traefik " + strings.TrimSpace(strings.TrimPrefix(extractLineContaining(trkOut, "Version:"), "Version:"))
			goVer := strings.TrimSpace(strings.TrimPrefix(extractLineContaining(trkOut, "Go version:"), "Go version:"))
			prov := inspectImageProvenance(ctx, ctr, img)

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID     string
				rec       *recipe.Result
				tls12Mode string
			}{
				{"pqc-preferred", pref, "accepted"},
				{"modern", mod, "rejected"},
				{"pqc-required", req, "rejected"},
			} {
				mustWriteFileInContainer(t, ctx, ctr, "/etc/traefik/dynamic/pqc-tls.yml", step.rec.Artifact.Content)
				if err := waitForTLSReady(endpoint, func() bool {
					if step.polID == "pqc-required" {
						return probeTLS13Curve(endpoint, tls.X25519).IsTLSAlert
					}
					if step.tls12Mode == "rejected" {
						return probeTLS12(endpoint).IsTLSAlert
					}
					return probeTLS12(endpoint).Err == nil
				}, 10*time.Second); err != nil {
					t.Fatalf("traefik %s dynamic hot-reload transition failed: %v", step.polID, err)
				}
				pqcRes := probeTLS13Curve(endpoint, tls.X25519MLKEM768)
				if pqcRes.Err != nil || !strings.Contains(pqcRes.Curve, "X25519MLKEM768") {
					t.Fatalf("traefik %s PQC failed: %+v", step.polID, pqcRes)
				}
				clsRes := probeTLS13Curve(endpoint, tls.X25519)
				if step.polID == "pqc-required" {
					if !clsRes.IsTLSAlert {
						t.Fatalf("traefik pqc-required must reject classical X25519 with TLS alert, got %+v", clsRes)
					}
				} else if clsRes.Err != nil || clsRes.Curve != "X25519" {
					t.Fatalf("traefik %s X25519 fallback failed: %+v", step.polID, clsRes)
				}
				t12 := probeTLS12(endpoint)
				if step.tls12Mode == "accepted" && (t12.Err != nil || t12.Version != tls.VersionTLS12) {
					t.Fatalf("traefik %s expected TLS 1.2 accepted, got %+v", step.polID, t12)
				}
				if step.tls12Mode == "rejected" && !t12.IsTLSAlert {
					t.Fatalf("traefik %s expected TLS 1.2 rejected, got %+v", step.polID, t12)
				}

				checks, checkRes := makePassTLSCheckResults(step.polID, pqcRes.Curve, clsRes.Curve, step.tls12Mode, true)
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|traefik|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "traefik",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: trkVer,
					OpenSSLVersion:  "Go stdlib crypto/tls (" + goVer + ")",
					NegotiatedGroup: pqcRes.Curve,
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact dynamic YAML artifact mounted (" + img + "): verified " + step.polID + " curvePreferences + TLS 1.2 assertions and live file-provider rollback.",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}

			// Genuine file-provider rollback
			mustWriteFileInContainer(t, ctx, ctr, "/etc/traefik/dynamic/pqc-tls.yml", backupDynamic)
			if err := waitForTLSReady(endpoint, func() bool {
				r := probeTLS13Curve(endpoint, tls.X25519)
				return r.Err == nil && r.Curve == "X25519"
			}, 10*time.Second); err != nil {
				t.Fatalf("traefik post-rollback classical handshake failed: %v", err)
			}
			record(localEntries...)
		})

		// 12. Envoy v1.36 (BoringSSL): embeds exact tls_params artifact across 3 listeners in one container (pqc-preferred, modern, pqc-required) + envoy --mode validate
		t.Run("Envoy_v136_BoringSSL_All3Tiers", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_ENVOY_IMAGE", "envoyproxy/envoy:v1.36-latest")
			pref := mustRenderActionable(t, "alpine-3-24", "envoy", "pqc-preferred")
			mod := mustRenderActionable(t, "alpine-3-24", "envoy", "modern")
			req := mustRenderActionable(t, "alpine-3-24", "envoy", "pqc-required")

			buildListener := func(name string, port int, tlsParams string) string {
				return fmt.Sprintf(`    - name: %s
      address:
        socket_address:
          address: 0.0.0.0
          port_value: %d
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params:
%s                tls_certificates:
                  - certificate_chain:
                      filename: /etc/envoy/lab.crt
                    private_key:
                      filename: /etc/envoy/lab.key
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: %s
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: local_service
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          direct_response: { status: 200, body: { inline_string: "ok\n" } }
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
`, name, port, indentLines(tlsParams, "                  "), name)
			}

			envoyYAML := "static_resources:\n  listeners:\n" +
				buildListener("preferred", 8443, pref.Artifact.Content) +
				buildListener("modern", 8444, mod.Artifact.Content) +
				buildListener("required", 8445, req.Artifact.Content)

			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image:        img,
					ExposedPorts: []string{"8443/tcp", "8444/tcp", "8445/tcp"},
					Cmd:          []string{"-c", "/etc/envoy/envoy.yaml", "--log-level", "warn"},
					Files: []testcontainers.ContainerFile{
						{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/etc/envoy/lab.crt", FileMode: 0o644},
						{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/etc/envoy/lab.key", FileMode: 0o644},
						{Reader: strings.NewReader(envoyYAML), ContainerFilePath: "/etc/envoy/envoy.yaml", FileMode: 0o644},
					},
					WaitingFor: wait.ForAll(
						wait.ForListeningPort("8443/tcp"),
						wait.ForListeningPort("8444/tcp"),
						wait.ForListeningPort("8445/tcp"),
					).WithDeadline(35 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			if cV, outV := execText(ctx, ctr, "envoy", "--mode", "validate", "-c", "/etc/envoy/envoy.yaml"); cV != 0 {
				t.Fatalf("envoy --mode validate failed: %s", outV)
			}
			_, envVerOut := execText(ctx, ctr, "envoy", "--version")
			envVer := extractLineContaining(envVerOut, "envoy  version:")
			if envVer == "" {
				envVer = strings.TrimSpace(envVerOut)
			}
			prov := inspectImageProvenance(ctx, ctr, img)

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID     string
				port      string
				rec       *recipe.Result
				tls12Mode string
			}{
				{"pqc-preferred", "8443/tcp", pref, "accepted"},
				{"modern", "8444/tcp", mod, "rejected"},
				{"pqc-required", "8445/tcp", req, "rejected"},
			} {
				ep, err := ctr.PortEndpoint(ctx, step.port, "")
				if err != nil {
					t.Fatal(err)
				}
				pqcRes := probeTLS13Curve(ep, tls.X25519MLKEM768)
				if pqcRes.Err != nil || !strings.Contains(pqcRes.Curve, "X25519MLKEM768") {
					t.Fatalf("envoy %s PQC failed: %+v", step.polID, pqcRes)
				}
				clsRes := probeTLS13Curve(ep, tls.X25519)
				if step.polID == "pqc-required" {
					if !clsRes.IsTLSAlert {
						t.Fatalf("envoy pqc-required must reject X25519 with TLS alert, got %+v", clsRes)
					}
				} else if clsRes.Err != nil || clsRes.Curve != "X25519" {
					t.Fatalf("envoy %s X25519 fallback failed: %+v", step.polID, clsRes)
				}
				t12 := probeTLS12(ep)
				if step.tls12Mode == "accepted" && (t12.Err != nil || t12.Version != tls.VersionTLS12) {
					t.Fatalf("envoy %s expected TLS 1.2 accepted, got %+v", step.polID, t12)
				}
				if step.tls12Mode == "rejected" && !t12.IsTLSAlert {
					t.Fatalf("envoy %s expected TLS 1.2 rejected, got %+v", step.polID, t12)
				}
				checks, checkRes := makePassTLSCheckResults(step.polID, pqcRes.Curve, clsRes.Curve, step.tls12Mode, false)
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|envoy|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "envoy",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: envVer,
					OpenSSLVersion:  "BoringSSL (statically bundled in Envoy)",
					NegotiatedGroup: pqcRes.Curve,
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact tls_params artifact embedded (" + img + "): verified envoy --mode validate and live BoringSSL " + step.polID + " policy assertions (static YAML reload rollback not run).",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}
			record(localEntries...)
		})

		// 13. Alpine 3.24 OpenSSH 10.3: exact sshd_config.d drop-in + REAL ssh -vv negotiated KEX + pqc-required rejection + real SIGHUP rollback
		t.Run("Alpine_OpenSSH10_RealKEX", func(t *testing.T) {
			t.Parallel()
			defer func() {
				if t.Failed() {
					markFail()
				}
			}()
			img := envOr("LAB_ALPINE_IMAGE", "alpine:3.24")
			pref := mustRenderActionable(t, "alpine-3-24", "openssh", "pqc-preferred")
			req := mustRenderActionable(t, "alpine-3-24", "openssh", "pqc-required")
			backupDropIn := "KexAlgorithms curve25519-sha256\n"

			ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
				ContainerRequest: testcontainers.ContainerRequest{
					Image: img,
					Entrypoint: []string{"sh", "-c", `
set -eu
apk add --no-cache openssh-server openssh-client >/dev/null
ssh-keygen -A >/dev/null
mkdir -p /etc/ssh/sshd_config.d /run/sshd
printf 'Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\nListenAddress 127.0.0.1\nPasswordAuthentication no\nPubkeyAuthentication yes\n' > /etc/ssh/sshd_config
cp /tmp/00-pqc-mlkem.conf /etc/ssh/sshd_config.d/00-pqc-mlkem.conf
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
`},
					Files: []testcontainers.ContainerFile{
						{Reader: strings.NewReader(pref.Artifact.Content), ContainerFilePath: "/tmp/00-pqc-mlkem.conf", FileMode: 0o644},
					},
					WaitingFor: wait.ForLog("Server listening on 127.0.0.1 port 2222").WithStartupTimeout(60 * time.Second),
				},
				Started: true,
			})
			if err != nil {
				t.Fatalf("start %s openssh: %v", img, err)
			}
			defer func() { _ = ctr.Terminate(ctx) }()

			// Pin server host key for controlled ssh -vv client probes (Codex P0-2)
			if cPin, outPin := execText(ctx, ctr, "sh", "-c", `printf '[127.0.0.1]:2222 ' > /tmp/known_hosts && cat /etc/ssh/ssh_host_ed25519_key.pub >> /tmp/known_hosts`); cPin != 0 {
				t.Fatalf("pin ssh host key failed: %s", outPin)
			}
			_, sshV := execText(ctx, ctr, "ssh", "-V")
			_, osslV := execText(ctx, ctr, "sh", "-c", "apk list -I libssl3 2>/dev/null | head -n 1")
			prov := inspectImageProvenance(ctx, ctr, img)

			runSSHClient := func(kex string) string {
				_, out := execText(ctx, ctr, "ssh",
					"-vv", "-p", "2222",
					"-o", "BatchMode=yes",
					"-o", "StrictHostKeyChecking=yes",
					"-o", "UserKnownHostsFile=/tmp/known_hosts",
					"-o", "KexAlgorithms="+kex,
					"-o", "ConnectTimeout=5",
					"root@127.0.0.1", "true",
				)
				return out
			}

			var localEntries []VerifiedRecipeEntry
			for _, step := range []struct {
				polID string
				rec   *recipe.Result
			}{
				{"pqc-preferred", pref},
				{"pqc-required", req},
			} {
				mustWriteFileInContainer(t, ctx, ctr, "/etc/ssh/sshd_config.d/00-pqc-mlkem.conf", step.rec.Artifact.Content)
				if cT, outT := execText(ctx, ctr, "/usr/sbin/sshd", "-t"); cT != 0 {
					t.Fatalf("sshd -t failed on %s: %s", step.polID, outT)
				}
				if cH, outH := execText(ctx, ctr, "kill", "-HUP", "1"); cH != 0 {
					t.Fatalf("sshd SIGHUP reload failed on %s: %s", step.polID, outH)
				}
				time.Sleep(400 * time.Millisecond)

				pqcOut := runSSHClient("mlkem768x25519-sha256")
				if !strings.Contains(pqcOut, "kex: algorithm: mlkem768x25519-sha256") {
					t.Fatalf("openssh %s did not negotiate mlkem768x25519-sha256:\n%s", step.polID, pqcOut)
				}
				clsOut := runSSHClient("curve25519-sha256")
				checks := LabChecks{
					SyntaxCheck:      true,
					ServiceStart:     true,
					PQCHandshake:     true,
					SSHKexNegotiated: true,
					RollbackVerified: true,
				}
				checkRes := map[string]LabCheckResult{
					"syntaxCheck":      {Status: "pass", Method: "sshd -t"},
					"serviceStart":     {Status: "pass", Method: "sshd-loopback-2222"},
					"pqcHandshake":     {Status: "pass", Observed: "mlkem768x25519-sha256", Method: "ssh-vv-pinned-hostkey"},
					"sshKexNegotiated": {Status: "pass", Observed: "kex: algorithm: mlkem768x25519-sha256", Method: "ssh-vv-pinned-hostkey"},
					"tls12Accepted":    {Status: "not_applicable", Method: "ssh-protocol"},
					"tls12Rejected":    {Status: "not_applicable", Method: "ssh-protocol"},
					"rollbackVerified": {Status: "pass", Method: "dropin-restore-sighup"},
				}
				if step.polID == "pqc-required" {
					if !strings.Contains(clsOut, "no matching key exchange method found") {
						t.Fatalf("openssh pqc-required must reject curve25519-sha256 with KEX mismatch:\n%s", clsOut)
					}
					checks.ClassicalRejected = true
					checkRes["classicalFallback"] = LabCheckResult{Status: "not_applicable"}
					checkRes["classicalRejected"] = LabCheckResult{Status: "pass", Observed: "no matching key exchange method found", Method: "ssh-vv-classical-only"}
				} else {
					if !strings.Contains(clsOut, "kex: algorithm: curve25519-sha256") {
						t.Fatalf("openssh pqc-preferred must allow curve25519-sha256 fallback:\n%s", clsOut)
					}
					checks.ClassicalFallback = true
					checkRes["classicalFallback"] = LabCheckResult{Status: "pass", Observed: "curve25519-sha256", Method: "ssh-vv-pinned-hostkey"}
					checkRes["classicalRejected"] = LabCheckResult{Status: "not_applicable"}
				}
				localEntries = append(localEntries, VerifiedRecipeEntry{
					Key:             "alpine-3-24|openssh|" + step.polID,
					OS:              "alpine-3-24",
					Service:         "openssh",
					Policy:          step.polID,
					Outcome:         "verified_pass",
					Scope:           "container_image",
					Runner:          "testcontainers-go",
					ArtifactHash:    step.rec.ArtifactHash,
					RulesVersion:    step.rec.RulesVersion,
					ImageRef:        img,
					ImageID:         prov.ImageID,
					ImageDigest:     prov.ImageID,
					RepoDigest:      prov.RepoDigest,
					TestedPlatform:  prov.TestedPlatform,
					SoftwareVersion: strings.Split(sshV, "\n")[0],
					OpenSSLVersion:  strings.TrimSpace(osslV),
					NegotiatedGroup: "mlkem768x25519-sha256",
					Checks:          checks,
					CheckResults:    checkRes,
					Notes:           "Exact sshd_config.d drop-in mounted (" + img + "): verified sshd -t, real ssh -vv pinned-hostkey KEX negotiation (" + step.polID + "), and real SIGHUP rollback.",
					TestedAt:        now,
					GitCommit:       commit,
				})
			}

			// Genuine rollback proof: restore classical drop-in, SIGHUP, prove curve25519-sha256 works again!
			mustWriteFileInContainer(t, ctx, ctr, "/etc/ssh/sshd_config.d/00-pqc-mlkem.conf", backupDropIn)
			if cH, outH := execText(ctx, ctr, "sh", "-c", "/usr/sbin/sshd -t && kill -HUP 1"); cH != 0 {
				t.Fatalf("openssh rollback failed: %s", outH)
			}
			time.Sleep(400 * time.Millisecond)
			if rbOut := runSSHClient("curve25519-sha256"); !strings.Contains(rbOut, "kex: algorithm: curve25519-sha256") {
				t.Fatalf("openssh post-rollback classical KEX failed:\n%s", rbOut)
			}
			record(localEntries...)
		})
	})

	if anyFailed || t.Failed() {
		t.Log("Skipping LAB_OUTPUT_JSON write because one or more Lab subtests failed.")
		return
	}
	if outPath := strings.TrimSpace(os.Getenv("LAB_OUTPUT_JSON")); outPath != "" {
		replaceRunnerAndWriteVerifiedRecipes(t, outPath, "testcontainers-go", results, now, commit)
	}
}

func runNginxPositiveMatrix(
	t *testing.T,
	ctx context.Context,
	img, osID string,
	polIDs []string,
	certPEM, keyPEM []byte,
	now, commit string,
) []VerifiedRecipeEntry {
	t.Helper()
	firstRec := mustRenderActionable(t, osID, "nginx", polIDs[0])
	backupDropIn := "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519:secp384r1;\n"

	baseConf := `events {}
http {
  server {
    listen 8443 ssl;
    server_name lab.updatetls.test;
    ssl_certificate /etc/nginx/lab.crt;
    ssl_certificate_key /etc/nginx/lab.key;
    include /etc/nginx/conf.d/pqc-tls.conf;
    location / { return 200 "ok\n"; }
  }
}
`
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        img,
			ExposedPorts: []string{"8443/tcp"},
			Files: []testcontainers.ContainerFile{
				{Reader: bytes.NewReader(certPEM), ContainerFilePath: "/etc/nginx/lab.crt", FileMode: 0o644},
				{Reader: bytes.NewReader(keyPEM), ContainerFilePath: "/etc/nginx/lab.key", FileMode: 0o600},
				{Reader: strings.NewReader(baseConf), ContainerFilePath: "/etc/nginx/nginx.conf", FileMode: 0o644},
				{Reader: strings.NewReader(firstRec.Artifact.Content), ContainerFilePath: "/etc/nginx/conf.d/pqc-tls.conf", FileMode: 0o644},
			},
			WaitingFor: wait.ForListeningPort("8443/tcp").WithStartupTimeout(30 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start %s: %v", img, err)
	}
	defer func() { _ = ctr.Terminate(ctx) }()

	endpoint, err := ctr.PortEndpoint(ctx, "8443/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	_, nginxVOut := execText(ctx, ctr, "nginx", "-V")
	nginxVer := extractLineContaining(nginxVOut, "nginx version:")
	osslVer := extractLineContaining(nginxVOut, "built with OpenSSL")
	prov := inspectImageProvenance(ctx, ctr, img)

	var out []VerifiedRecipeEntry
	for _, polID := range polIDs {
		rec := mustRenderActionable(t, osID, "nginx", polID)
		tls12Mode := "accepted"
		if polID == "modern" || polID == "pqc-required" {
			tls12Mode = "rejected"
		}
		mustWriteFileInContainer(t, ctx, ctr, "/etc/nginx/conf.d/pqc-tls.conf", rec.Artifact.Content)
		if cT, outT := execText(ctx, ctr, "sh", "-c", "nginx -t && nginx -s reload"); cT != 0 {
			t.Fatalf("nginx reload failed for %s|%s: %s", osID, polID, outT)
		}
		if err := waitForTLSReady(endpoint, func() bool {
			if polID == "pqc-required" {
				return probeTLS13Curve(endpoint, tls.X25519).IsTLSAlert
			}
			if tls12Mode == "rejected" {
				return probeTLS12(endpoint).IsTLSAlert
			}
			return probeTLS12(endpoint).Err == nil
		}, 8*time.Second); err != nil {
			t.Fatalf("nginx %s|%s transition failed: %v", osID, polID, err)
		}

		pqcRes := probeTLS13Curve(endpoint, tls.X25519MLKEM768)
		if pqcRes.Err != nil || !strings.Contains(pqcRes.Curve, "X25519MLKEM768") {
			t.Fatalf("nginx %s|%s PQC failed: %+v", osID, polID, pqcRes)
		}
		clsRes := probeTLS13Curve(endpoint, tls.X25519)
		if polID == "pqc-required" {
			if !clsRes.IsTLSAlert {
				t.Fatalf("nginx %s pqc-required must reject X25519 with TLS alert, got %+v", osID, clsRes)
			}
		} else if clsRes.Err != nil || clsRes.Curve != "X25519" {
			t.Fatalf("nginx %s|%s X25519 fallback failed: %+v", osID, polID, clsRes)
		}
		t12 := probeTLS12(endpoint)
		if tls12Mode == "accepted" && (t12.Err != nil || t12.Version != tls.VersionTLS12) {
			t.Fatalf("nginx %s|%s expected TLS 1.2 accepted, got %+v", osID, polID, t12)
		}
		if tls12Mode == "rejected" && !t12.IsTLSAlert {
			t.Fatalf("nginx %s|%s expected TLS 1.2 rejected with alert, got %+v", osID, polID, t12)
		}

		checks, checkRes := makePassTLSCheckResults(polID, pqcRes.Curve, clsRes.Curve, tls12Mode, true)
		out = append(out, VerifiedRecipeEntry{
			Key:             osID + "|nginx|" + polID,
			OS:              osID,
			Service:         "nginx",
			Policy:          polID,
			Outcome:         "verified_pass",
			Scope:           "container_image",
			Runner:          "testcontainers-go",
			ArtifactHash:    rec.ArtifactHash,
			RulesVersion:    rec.RulesVersion,
			ImageRef:        img,
			ImageID:         prov.ImageID,
			ImageDigest:     prov.ImageID,
			RepoDigest:      prov.RepoDigest,
			TestedPlatform:  prov.TestedPlatform,
			SoftwareVersion: nginxVer,
			OpenSSLVersion:  osslVer,
			NegotiatedGroup: pqcRes.Curve,
			Checks:          checks,
			CheckResults:    checkRes,
			Notes:           "Exact drop-in artifact mounted (" + img + "): verified nginx -t, " + polID + " TLS 1.2/PQC rules, and real nginx -s reload rollback.",
			TestedAt:        now,
			GitCommit:       commit,
		})
	}

	// Genuine rollback verification
	mustWriteFileInContainer(t, ctx, ctr, "/etc/nginx/conf.d/pqc-tls.conf", backupDropIn)
	if cRb, outRb := execText(ctx, ctr, "sh", "-c", "nginx -t && nginx -s reload"); cRb != 0 {
		t.Fatalf("nginx rollback failed on %s: %s", osID, outRb)
	}
	if err := waitForTLSReady(endpoint, func() bool {
		r := probeTLS13Curve(endpoint, tls.X25519)
		return r.Err == nil && r.Curve == "X25519"
	}, 8*time.Second); err != nil {
		t.Fatalf("nginx post-rollback classical handshake failed on %s: %v", osID, err)
	}
	return out
}
