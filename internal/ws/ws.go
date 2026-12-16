// Package ws is a minimal RFC 6455 WebSocket implementation (text/binary
// frames, ping/pong, close, fragmentation reassembly) built only on the Go
// standard library. It exists so the project has zero third-party
// dependencies. The client side supports ws:// and wss:// (TLS via
// crypto/tls; set RDVSH_TLS_INSECURE=1 only for local testing with
// self-signed certificates).
package ws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	opContinuation = 0
	opText         = 1
	opBinary       = 2
	opClose        = 8
	opPing         = 9
	opPong         = 10
)

const maxFramePayload = 16 << 20 // 16 MiB safety cap per reassembled message

// Conn is a WebSocket connection. ReadMessage and WriteMessage are safe to
// call from one goroutine each; writes are serialised internally.
type Conn struct {
	c        net.Conn
	br       *bufio.Reader
	isServer bool
	wmu      sync.Mutex
	closed   bool
}

// Accept upgrades an HTTP request to a WebSocket (server side).
func Accept(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "not a websocket request", http.StatusBadRequest)
		return nil, errors.New("not a websocket request")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("hijack unsupported")
	}
	nc, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	h := sha1.New()
	h.Write([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	if err := brw.Flush(); err != nil {
		nc.Close()
		return nil, err
	}
	return &Conn{c: nc, br: brw.Reader, isServer: true}, nil
}

// Dial connects to a ws:// or wss:// URL (client side).
func Dial(rawurl string, timeout time.Duration) (*Conn, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("unsupported scheme %q (want ws:// or wss://)", u.Scheme)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "wss" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	d := &net.Dialer{Timeout: timeout}
	var nc net.Conn
	if u.Scheme == "wss" {
		serverName := u.Hostname()
		cfg := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
		if os.Getenv("RDVSH_TLS_INSECURE") == "1" {
			cfg.InsecureSkipVerify = true // local testing only; never in production
		}
		nc, err = tls.DialWithDialer(d, "tcp", host, cfg)
	} else {
		nc, err = d.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}
	keyB := make([]byte, 16)
	if _, err := rand.Read(keyB); err != nil {
		nc.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyB)
	path := u.RequestURI()
	fmt.Fprintf(nc, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, u.Host, key)
	br := bufio.NewReader(nc)
	status, err := br.ReadString('\n')
	if err != nil {
		nc.Close()
		return nil, err
	}
	if !strings.Contains(status, "101") {
		nc.Close()
		return nil, fmt.Errorf("websocket upgrade failed: %s", strings.TrimSpace(status))
	}
	// Consume headers up to the blank line.
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			nc.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &Conn{c: nc, br: br, isServer: false}, nil
}

// SetReadDeadline sets the deadline for future reads.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.c.SetReadDeadline(t) }

// Close closes the underlying connection.
func (c *Conn) Close() error {
	c.closed = true
	return c.c.Close()
}

func (c *Conn) writeFrame(op byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	var hdr []byte
	hdr = append(hdr, 0x80|op)
	maskBit := byte(0)
	if !c.isServer {
		maskBit = 0x80
	}
	switch {
	case len(payload) < 126:
		hdr = append(hdr, maskBit|byte(len(payload)))
	case len(payload) <= 0xffff:
		hdr = append(hdr, maskBit|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		hdr = append(hdr, maskBit|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(payload)))
		hdr = append(hdr, b[:]...)
	}
	var mask [4]byte
	if !c.isServer {
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		hdr = append(hdr, mask[:]...)
	}
	if _, err := c.c.Write(hdr); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	out := payload
	if !c.isServer {
		out = make([]byte, len(payload))
		for i := range payload {
			out[i] = payload[i] ^ mask[i%4]
		}
	}
	_, err := c.c.Write(out)
	return err
}

// WriteMessage sends one text message.
func (c *Conn) WriteMessage(data []byte) error { return c.writeFrame(opText, data) }

func (c *Conn) readFrame() (fin bool, op byte, payload []byte, err error) {
	var h [2]byte
	if _, err = io.ReadFull(c.br, h[:]); err != nil {
		return false, 0, nil, err
	}
	fin = h[0]&0x80 != 0
	op = h[0] & 0x0f
	masked := h[1]&0x80 != 0
	length := uint64(h[1] & 0x7f)
	switch length {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(c.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(b[:])
	}
	if length > maxFramePayload {
		return false, 0, nil, errors.New("frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(c.br, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, op, payload, nil
}

// ReadMessage returns the next complete message, answering pings with pongs.
func (c *Conn) ReadMessage() ([]byte, error) {
	var buf []byte
	for {
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch op {
		case opPing:
			_ = c.writeFrame(opPong, payload)
			continue
		case opPong:
			continue
		case opClose:
			return nil, io.EOF
		case opText, opBinary, opContinuation:
			buf = append(buf, payload...)
			if len(buf) > maxFramePayload {
				return nil, errors.New("message too large")
			}
			if fin {
				return buf, nil
			}
		}
	}
}
