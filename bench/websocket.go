package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// A small WebSocket (RFC 6455) for the echo measurement: whole text and binary
// messages out, any framing in, no extensions. It is written by hand so that
// the program needs nothing outside the standard library.

const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA

	finBit        = 0x80
	extensionBits = 0x70
	maskBit       = 0x80

	maxFramePayload = 1 << 20

	// acceptGUID is the constant every server appends to the client's key (RFC 6455, 1.3).
	acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

type wsConn struct {
	conn   net.Conn
	reader *bufio.Reader
	masked bool   // clients mask what they send, servers do not
	out    []byte // the frame being written; reused
	in     []byte // the payload read last; reused
}

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + acceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// dialWebSocket opens a connection over the route and upgrades it.
func dialWebSocket(ctx context.Context, r *route, hostPort, path string) (*wsConn, error) {
	conn, err := r.dial(ctx, hostPort)
	if err != nil {
		return nil, err
	}
	c, err := upgrade(ctx, conn, hostPort, path)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func upgrade(ctx context.Context, conn net.Conn, hostPort, path string) (*wsConn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
		defer conn.SetDeadline(time.Time{})
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce)
	_, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, hostPort, key)
	if err != nil {
		return nil, err
	}
	// The reader stays with the connection: frames that arrive together with
	// the answer are already in its buffer.
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, fmt.Errorf("answer to the upgrade request: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("answer to the upgrade request: %s", resp.Status)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		return nil, errors.New("answer to the upgrade request: wrong Sec-WebSocket-Accept")
	}
	return &wsConn{conn: conn, reader: reader, masked: true}, nil
}

// serveEcho is the origin's WebSocket endpoint.
func serveEcho(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "this is a WebSocket endpoint", http.StatusBadRequest)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer conn.Close()
	fmt.Fprintf(buffered, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", acceptKey(key))
	if buffered.Flush() != nil {
		return
	}
	c := &wsConn{conn: conn, reader: buffered.Reader}
	c.echo()
}

// echo sends every frame back as it came, so that a message which arrives in
// fragments returns in the same fragments. It ends with the connection.
func (c *wsConn) echo() error {
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return err
		}
		switch opcode {
		case opPing:
			err = c.writeFrame(true, opPong, payload)
		case opPong:
		case opClose:
			return c.writeFrame(true, opClose, payload)
		default:
			err = c.writeFrame(fin, opcode, payload)
		}
		if err != nil {
			return err
		}
	}
}

// writeMessage sends payload as one unfragmented message.
func (c *wsConn) writeMessage(opcode byte, payload []byte) error {
	return c.writeFrame(true, opcode, payload)
}

// readMessage returns the next text or binary message, put together from its
// fragments, and answers pings on the way. The result is valid until the next read.
func (c *wsConn) readMessage() ([]byte, error) {
	var assembled []byte
	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		switch opcode {
		case opPing:
			if err := c.writeFrame(true, opPong, payload); err != nil {
				return nil, err
			}
		case opPong:
		case opClose:
			return nil, errors.New("websocket: closed by the other side")
		case opText, opBinary, opContinuation:
			if fin && assembled == nil {
				return payload, nil
			}
			assembled = append(assembled, payload...)
			if fin {
				return assembled, nil
			}
		default:
			return nil, fmt.Errorf("websocket: unknown opcode %#x", opcode)
		}
	}
}

func (c *wsConn) setDeadline(t time.Time) { c.conn.SetDeadline(t) }

// close says goodbye and drops the connection without waiting for the answer.
func (c *wsConn) close() {
	c.conn.SetDeadline(time.Now().Add(time.Second))
	c.writeFrame(true, opClose, nil)
	c.conn.Close()
}

// writeFrame hands the whole frame to the connection in one write.
func (c *wsConn) writeFrame(fin bool, opcode byte, payload []byte) error {
	first, mask := opcode, byte(0)
	if fin {
		first |= finBit
	}
	if c.masked {
		mask = maskBit
	}
	frame := append(c.out[:0], first)
	switch n := len(payload); {
	case n < 126:
		frame = append(frame, mask|byte(n))
	case n <= 0xFFFF:
		frame = binary.BigEndian.AppendUint16(append(frame, mask|126), uint16(n))
	default:
		frame = binary.BigEndian.AppendUint64(append(frame, mask|127), uint64(n))
	}
	if c.masked {
		// The key only has to differ from frame to frame; nothing here is secret.
		var key [4]byte
		binary.BigEndian.PutUint32(key[:], mathrand.Uint32())
		frame = append(frame, key[:]...)
		body := len(frame)
		frame = append(frame, payload...)
		applyMask(frame[body:], key)
	} else {
		frame = append(frame, payload...)
	}
	c.out = frame
	_, err := c.conn.Write(frame)
	return err
}

// readFrame reads one frame and returns its payload unmasked. The payload is
// valid until the next read.
func (c *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var head [2]byte
	if _, err = io.ReadFull(c.reader, head[:]); err != nil {
		return false, 0, nil, err
	}
	if head[0]&extensionBits != 0 {
		return false, 0, nil, errors.New("websocket: frame uses an extension that was not negotiated")
	}
	size := uint64(head[1] &^ maskBit)
	switch size {
	case 126:
		var long [2]byte
		if _, err = io.ReadFull(c.reader, long[:]); err != nil {
			return false, 0, nil, err
		}
		size = uint64(binary.BigEndian.Uint16(long[:]))
	case 127:
		var long [8]byte
		if _, err = io.ReadFull(c.reader, long[:]); err != nil {
			return false, 0, nil, err
		}
		size = binary.BigEndian.Uint64(long[:])
	}
	if size > maxFramePayload {
		return false, 0, nil, fmt.Errorf("websocket: frame of %d bytes, the limit is %d", size, maxFramePayload)
	}
	var key [4]byte
	masked := head[1]&maskBit != 0
	if masked {
		if _, err = io.ReadFull(c.reader, key[:]); err != nil {
			return false, 0, nil, err
		}
	}
	c.in = slices.Grow(c.in[:0], int(size))[:size]
	if _, err = io.ReadFull(c.reader, c.in); err != nil {
		return false, 0, nil, err
	}
	if masked {
		applyMask(c.in, key)
	}
	return head[0]&finBit != 0, head[0] &^ (finBit | extensionBits), c.in, nil
}

func applyMask(payload []byte, key [4]byte) {
	for i := range payload {
		payload[i] ^= key[i%4]
	}
}
