package probe

import (
	"bytes"
	"net"
	"sync"
)

const maxTapBufferBytes = 65536 // Hard 64KB cap on raw record + handshake reassembly buffers

// RFC 8446 Section 4.1.3 HelloRetryRequest ServerHello.random sentinel value.
var hrrMagicRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

type HandshakeTapMetrics struct {
	ClientHelloBytes       int  `json:"clientHelloBytes"`
	ClientHelloRecordBytes int  `json:"clientHelloRecordBytes"`
	TotalWrittenBytes      int  `json:"totalWrittenBytes"`
	TotalReadBytes         int  `json:"totalReadBytes"`
	HelloRetryObserved     bool `json:"helloRetryObserved"`
	ClientHelloCount       int  `json:"clientHelloCount"`
	ServerHelloCount       int  `json:"serverHelloCount"`
	ParseIncomplete        bool `json:"parseIncomplete"`
}

type recordStreamParser struct {
	rawRecBuf      []byte
	hsBuf          []byte
	overflowed     bool
	chRecordBytes  int
	inInitialCH    bool
	chFound        bool
	firstCHBytes   int
	chCount        int
	shCount        int
	hrrObserved    bool
	nonHRRSHFound  bool
	encrypted      bool
	isClientWrite  bool
}

func (p *recordStreamParser) feed(chunk []byte) {
	if p.overflowed || p.encrypted || len(chunk) == 0 {
		return
	}
	if len(p.rawRecBuf)+len(chunk) > maxTapBufferBytes {
		p.overflowed = true
		p.rawRecBuf = nil
		p.hsBuf = nil
		return
	}
	p.rawRecBuf = append(p.rawRecBuf, chunk...)

	for len(p.rawRecBuf) >= 5 {
		recType := p.rawRecBuf[0]
		recLen := int(p.rawRecBuf[3])<<8 | int(p.rawRecBuf[4])
		if recLen > 18432 { // RFC 8446 max TLS record length with overhead
			p.overflowed = true
			return
		}
		total := 5 + recLen
		if len(p.rawRecBuf) < total {
			return
		}
		payload := p.rawRecBuf[5:total]

		// ContentType 20 = ChangeCipherSpec. In TLS 1.2, subsequent ContentType 22 records
		// (Finished) are encrypted and must not be parsed as plaintext handshake headers.
		// In TLS 1.3 middlebox-compat mode, CCS may appear after ClientHello/ServerHello;
		// once non-HRR ServerHello (read) or ClientHello + CCS (write, post-SH) is seen,
		// stop plaintext handshake parsing cleanly.
		if recType == 20 {
			if (!p.isClientWrite && p.nonHRRSHFound) || (p.isClientWrite && p.chFound) {
				// On client write, TLS 1.3 middlebox compat can emit CCS before 2nd ClientHello (after HRR),
				// so only mark encrypted on read side after non-HRR ServerHello, or on write side when
				// a CCS arrives and hsBuf is already clean (TLS 1.2 Finished follows immediately).
				if !p.isClientWrite && p.nonHRRSHFound {
					p.encrypted = true
					p.rawRecBuf = nil
					p.hsBuf = nil
					return
				}
			}
			p.rawRecBuf = p.rawRecBuf[total:]
			continue
		}

		// ContentType 23 = Application Data (in TLS 1.3 without middlebox-compat CCS, encrypted
		// handshake messages immediately follow ServerHello/ClientHello as ContentType 23).
		if recType == 23 {
			if (!p.isClientWrite && p.nonHRRSHFound) || (p.isClientWrite && p.chFound) {
				p.encrypted = true
				p.rawRecBuf = nil
				p.hsBuf = nil
				return
			}
			p.rawRecBuf = p.rawRecBuf[total:]
			continue
		}

		// ContentType 22 = TLS Handshake (may span multiple records or hold multiple handshake messages)
		if recType == 22 {
			if p.isClientWrite && !p.chFound {
				p.chRecordBytes += total
			}
			// Once non-HRR ServerHello is parsed on the read side, ignore subsequent large TLS 1.2
			// Certificate chains or encrypted Finished records rather than overflowing the tap buffer.
			if !p.isClientWrite && p.nonHRRSHFound {
				p.rawRecBuf = p.rawRecBuf[total:]
				continue
			}
			if len(p.hsBuf)+len(payload) > maxTapBufferBytes {
				p.overflowed = true
				p.rawRecBuf = nil
				p.hsBuf = nil
				return
			}
			p.hsBuf = append(p.hsBuf, payload...)
			p.parseHandshakeMessages()
		}
		p.rawRecBuf = p.rawRecBuf[total:]
	}
}

func (p *recordStreamParser) parseHandshakeMessages() {
	for len(p.hsBuf) >= 4 {
		hsType := p.hsBuf[0]
		hsLen := int(p.hsBuf[1])<<16 | int(p.hsBuf[2])<<8 | int(p.hsBuf[3])
		msgTotal := 4 + hsLen
		if msgTotal > maxTapBufferBytes {
			p.overflowed = true
			return
		}
		if len(p.hsBuf) < msgTotal {
			return // Wait for next TLS record carrying remaining handshake bytes
		}
		msg := p.hsBuf[:msgTotal]

		if p.isClientWrite && hsType == 1 { // ClientHello
			p.chCount++
			if !p.chFound {
				p.chFound = true
				p.firstCHBytes = msgTotal
			}
		} else if !p.isClientWrite && hsType == 2 { // ServerHello / HelloRetryRequest
			p.shCount++
			// Handshake header(4) + legacy_version(2) + random(32) = 38 bytes minimum
			if len(msg) >= 38 && bytes.Equal(msg[6:38], hrrMagicRandom) {
				p.hrrObserved = true
			} else {
				p.nonHRRSHFound = true
			}
		}

		p.hsBuf = p.hsBuf[msgTotal:]
	}
}

// tlsTapConn wraps a net.Conn to inspect raw TLS records with multi-record reassembly.
type tlsTapConn struct {
	net.Conn
	mu          sync.Mutex
	active      bool
	totalWrite  int
	totalRead   int
	writeParser recordStreamParser
	readParser  recordStreamParser
}

func newTLSTapConn(c net.Conn) *tlsTapConn {
	return &tlsTapConn{
		Conn:        c,
		active:      true,
		writeParser: recordStreamParser{isClientWrite: true},
		readParser:  recordStreamParser{isClientWrite: false},
	}
}

func (t *tlsTapConn) StopCapture() HandshakeTapMetrics {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active = false
	m := HandshakeTapMetrics{
		ClientHelloBytes:       t.writeParser.firstCHBytes,
		ClientHelloRecordBytes: t.writeParser.chRecordBytes,
		TotalWrittenBytes:      t.totalWrite,
		TotalReadBytes:         t.totalRead,
		HelloRetryObserved:     t.readParser.hrrObserved,
		ClientHelloCount:       t.writeParser.chCount,
		ServerHelloCount:       t.readParser.shCount,
		ParseIncomplete: t.writeParser.overflowed || t.readParser.overflowed ||
			len(t.writeParser.hsBuf) > 0 || len(t.writeParser.rawRecBuf) > 0 ||
			len(t.readParser.hsBuf) > 0 || len(t.readParser.rawRecBuf) > 0,
	}
	t.writeParser.rawRecBuf = nil
	t.writeParser.hsBuf = nil
	t.readParser.rawRecBuf = nil
	t.readParser.hsBuf = nil
	return m
}

func (t *tlsTapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.mu.Lock()
		if t.active {
			t.totalWrite += n
			// Once the server has already sent a non-HRR ServerHello, no further ClientHello
			// can occur; stop feeding client write records (avoids TLS 1.2 encrypted Finished).
			if t.readParser.nonHRRSHFound {
				t.writeParser.encrypted = true
				t.writeParser.rawRecBuf = nil
				t.writeParser.hsBuf = nil
			} else {
				t.writeParser.feed(p[:n])
			}
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *tlsTapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.mu.Lock()
		if t.active {
			t.totalRead += n
			t.readParser.feed(p[:n])
		}
		t.mu.Unlock()
	}
	return n, err
}
