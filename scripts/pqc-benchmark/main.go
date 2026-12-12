package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type GroupSpec struct {
	ID      uint16
	HexID   string
	Name    string
	CurveID tls.CurveID
	IsPQC   bool
	IsPure  bool
}

var allGroups = []GroupSpec{
	{ID: 0x001d, HexID: "0x001d", Name: "X25519", CurveID: tls.X25519, IsPQC: false, IsPure: false},
	{ID: 0x11ec, HexID: "0x11ec", Name: "X25519MLKEM768", CurveID: tls.X25519MLKEM768, IsPQC: true, IsPure: false},
	{ID: 0x11eb, HexID: "0x11eb", Name: "SecP256r1MLKEM768", CurveID: tls.SecP256r1MLKEM768, IsPQC: true, IsPure: false},
	{ID: 0x11ed, HexID: "0x11ed", Name: "SecP384r1MLKEM1024", CurveID: tls.SecP384r1MLKEM1024, IsPQC: true, IsPure: false},
	{ID: 0x0202, HexID: "0x0202", Name: "MLKEM1024_PURE", CurveID: tls.CurveID(0x0202), IsPQC: true, IsPure: true},
}

// wireTapConn records exact TLS handshake record sizes (5-byte TLS record header + payload).
type wireTapConn struct {
	net.Conn
	chBytes    int
	shBytes    int
	chCount    int
	shCount    int
	hrrSeen    bool
	writeBuf   []byte
	readBuf    []byte
	capturedW  bool
	capturedR  bool
}

var hrrMagic = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func (c *wireTapConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && !c.capturedW && len(c.writeBuf) < 65536 {
		c.writeBuf = append(c.writeBuf, p[:n]...)
		c.parseClientRecords()
	}
	return n, err
}

func (c *wireTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.capturedR && len(c.readBuf) < 65536 {
		c.readBuf = append(c.readBuf, p[:n]...)
		c.parseServerRecords()
	}
	return n, err
}

func (c *wireTapConn) parseClientRecords() {
	b := c.writeBuf
	for len(b) >= 5 {
		recType := b[0]
		recLen := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+recLen {
			c.writeBuf = append(c.writeBuf[:0], b...)
			return
		}
		if recType == 0x16 && recLen >= 4 && b[5] == 0x01 { // Handshake -> ClientHello
			c.chCount++
			if c.chCount == 1 {
				c.chBytes = 5 + recLen
			}
		}
		b = b[5+recLen:]
	}
	c.writeBuf = append(c.writeBuf[:0], b...)
	if c.chCount >= 2 {
		c.capturedW = true
	}
}

func (c *wireTapConn) parseServerRecords() {
	b := c.readBuf
	for len(b) >= 5 {
		recType := b[0]
		recLen := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+recLen {
			c.readBuf = append(c.readBuf[:0], b...)
			return
		}
		if recType == 0x16 && recLen >= 38 && b[5] == 0x02 { // Handshake -> ServerHello
			c.shCount++
			var rnd [32]byte
			copy(rnd[:], b[5+6:5+38])
			if rnd == hrrMagic {
				c.hrrSeen = true
			} else if c.shBytes == 0 {
				c.shBytes = 5 + recLen
				c.capturedR = true
			}
		}
		b = b[5+recLen:]
	}
	c.readBuf = append(c.readBuf[:0], b...)
}

type BenchRow struct {
	Stack                  string  `json:"stack"`
	StackVersion           string  `json:"stackVersion"`
	GroupID                string  `json:"groupId"`
	GroupName              string  `json:"groupName"`
	IsPQC                  bool    `json:"isPqc"`
	IsPurePQC              bool    `json:"isPurePqc"`
	Status                 string  `json:"status"` // ok | not_supported | error
	NegotiatedCipher       string  `json:"negotiatedCipher,omitempty"`
	Samples                int     `json:"samples"`
	P50Ms                  float64 `json:"p50Ms"`
	P95Ms                  float64 `json:"p95Ms"`
	P99Ms                  float64 `json:"p99Ms"`
	MeanMs                 float64 `json:"meanMs"`
	HandshakesPerSec1      float64 `json:"handshakesPerSec1"`
	HandshakesPerSec4      float64 `json:"handshakesPerSec4"`
	ClientHelloRecordBytes int     `json:"clientHelloRecordBytes"`
	ServerHelloRecordBytes int     `json:"serverHelloRecordBytes"`
	HelloRetryObserved     bool    `json:"helloRetryObserved"`
	Error                  string  `json:"error,omitempty"`
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100.0*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return round2(sorted[idx])
}

func runSingleHandshake(addr string, g GroupSpec, captureWire bool) (time.Duration, tls.ConnectionState, *wireTapConn, error) {
	rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return 0, tls.ConnectionState{}, nil, err
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))

	var conn net.Conn = rawConn
	var tap *wireTapConn
	if captureWire {
		tap = &wireTapConn{Conn: rawConn}
		conn = tap
	}

	cfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "bench.updatetls.local",
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{g.CurveID},
		ClientSessionCache: nil,
	}
	tlsConn := tls.Client(conn, cfg)
	t0 := time.Now()
	if err := tlsConn.Handshake(); err != nil {
		return 0, tls.ConnectionState{}, tap, err
	}
	dur := time.Since(t0)
	st := tlsConn.ConnectionState()
	_ = tlsConn.Close()
	return dur, st, tap, nil
}

func benchmarkTarget(stack, stackVer, addr string, warmup, samples int, durSec int) []BenchRow {
	var rows []BenchRow
	for _, g := range allGroups {
		row := BenchRow{
			Stack:        stack,
			StackVersion: stackVer,
			GroupID:      g.HexID,
			GroupName:    g.Name,
			IsPQC:        g.IsPQC,
			IsPurePQC:    g.IsPure,
		}

		// 1. Fail-closed capability & wire-size probe
		_, st, tap, err := runSingleHandshake(addr, g, true)
		if err != nil {
			row.Status = "not_supported"
			row.Error = err.Error()
			rows = append(rows, row)
			continue
		}
		if st.CurveID != g.CurveID {
			row.Status = "not_supported"
			row.Error = fmt.Sprintf("negotiated curve 0x%04x != requested %s", uint16(st.CurveID), g.HexID)
			rows = append(rows, row)
			continue
		}
		row.NegotiatedCipher = tls.CipherSuiteName(st.CipherSuite)
		if tap != nil {
			row.ClientHelloRecordBytes = tap.chBytes
			row.ServerHelloRecordBytes = tap.shBytes
			row.HelloRetryObserved = tap.hrrSeen
		}

		// 2. Warmup
		for i := 0; i < warmup; i++ {
			_, wst, _, werr := runSingleHandshake(addr, g, false)
			if werr != nil || wst.CurveID != g.CurveID {
				row.Status = "error"
				row.Error = "warmup handshake mismatch"
				break
			}
		}
		if row.Status == "error" {
			rows = append(rows, row)
			continue
		}

		// 3. Single-concurrency latency distribution (pure TLS handshake time, excluding TCP dial)
		latMs := make([]float64, 0, samples)
		var sumMs float64
		tStart1 := time.Now()
		for i := 0; i < samples; i++ {
			d, sst, _, serr := runSingleHandshake(addr, g, false)
			if serr != nil || sst.CurveID != g.CurveID {
				continue
			}
			ms := float64(d.Microseconds()) / 1000.0
			latMs = append(latMs, ms)
			sumMs += ms
		}
		elapsed1 := time.Since(tStart1).Seconds()
		sort.Float64s(latMs)
		row.Samples = len(latMs)
		row.P50Ms = percentile(latMs, 50)
		row.P95Ms = percentile(latMs, 95)
		row.P99Ms = percentile(latMs, 99)
		if len(latMs) == 0 {
			row.Status = "error"
			row.Error = "zero successful latency samples"
			rows = append(rows, row)
			continue
		}
		row.MeanMs = round2(sumMs / float64(len(latMs)))
		row.HandshakesPerSec1 = round2(float64(len(latMs)) / elapsed1)

		// 4. 4-worker concurrent throughput test
		var count4 atomic.Int64
		deadline := time.Now().Add(time.Duration(durSec) * time.Second)
		tStart4 := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(deadline) {
					_, cst, _, cerr := runSingleHandshake(addr, g, false)
					if cerr == nil && cst.CurveID == g.CurveID {
						count4.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		elapsed4 := time.Since(tStart4).Seconds()
		row.HandshakesPerSec4 = round2(float64(count4.Load()) / elapsed4)
		row.Status = "ok"
		rows = append(rows, row)
	}
	return rows
}

func generateSelfSignedECDSA(certPath, keyPath string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "bench.updatetls.local"},
		DNSNames:     []string{"bench.updatetls.local", "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if certPath != "" && keyPath != "" {
		if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
			return tls.Certificate{}, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func startGoTLSServer(cert tls.Certificate) (string, func(), error) {
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

func main() {
	mode := flag.String("mode", "go", "bench mode: go | target | gencert")
	stack := flag.String("stack", "Go crypto/tls", "stack display name")
	stackVer := flag.String("version", runtime.Version(), "stack version")
	addr := flag.String("addr", "", "target host:port for mode=target")
	certPath := flag.String("cert", "", "cert output path")
	keyPath := flag.String("key", "", "key output path")
	warmup := flag.Int("warmup", 50, "warmup handshakes per group")
	samples := flag.Int("samples", 500, "measured sequential handshakes per group")
	durSec := flag.Int("dur", 3, "concurrent throughput test duration (seconds)")
	flag.Parse()

	if *mode == "gencert" {
		if _, err := generateSelfSignedECDSA(*certPath, *keyPath); err != nil {
			fmt.Fprintf(os.Stderr, "gencert failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("CERT_OK")
		return
	}

	var rows []BenchRow
	if *mode == "go" {
		cert, err := generateSelfSignedECDSA(*certPath, *keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cert error: %v\n", err)
			os.Exit(1)
		}
		srvAddr, stop, err := startGoTLSServer(cert)
		if err != nil {
			fmt.Fprintf(os.Stderr, "listen error: %v\n", err)
			os.Exit(1)
		}
		defer stop()
		rows = benchmarkTarget(*stack, *stackVer, srvAddr, *warmup, *samples, *durSec)
	} else {
		rows = benchmarkTarget(*stack, *stackVer, *addr, *warmup, *samples, *durSec)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rows); err != nil {
		fmt.Fprintf(os.Stderr, "json encode error: %v\n", err)
		os.Exit(1)
	}
}
