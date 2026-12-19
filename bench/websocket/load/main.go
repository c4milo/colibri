// The load of bench/run.sh --websocket (design §8 step 128): a WebSocket client that sends a
// fixed count of binary messages to an echo route and reads each echo. It is written from RFC
// 6455 and RFC 7692 over Go's standard library alone, so it shares no code with colibri or with
// a server it loads.
//
//	websocket-load -url ws://127.0.0.1:18480/echo -connections 8 -in-flight 16 -messages 200000 -bytes 64 [-deflate]
//
// Each connection keeps -in-flight messages on their way at most. It writes every message that
// its window has room for in one write, then reads echoes, so a server reads several messages
// at once when it is the slower side. Every message of a run holds the same bytes. With
// -deflate the client offers permessage-deflate with no context takeover on either side, sends
// each message compressed, and requires each echo compressed.
//
// The tool compares each echo with the message, byte for byte. It prints the count of echoes
// and exits 0 only when every message of the run was echoed whole.
package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"flag"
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

// RFC 6455 §1.3: the GUID a server appends to the key before it hashes it.
const acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// RFC 7692 §7.2.1 and §7.2.2: a sender removes these 4 bytes from the end of a compressed
// message, and a receiver appends them. finalBlock ends the DEFLATE stream for Go's reader.
var syncTail = []byte{0x00, 0x00, 0xff, 0xff}
var finalBlock = []byte{0x01, 0x00, 0x00, 0xff, 0xff}

// The offer of -deflate (RFC 7692 §7.1.1): no context takeover on either side, so each message
// of either peer inflates alone.
const deflateOffer = "permessage-deflate; client_no_context_takeover; server_no_context_takeover"

// How long a connection waits for a server's Close frame after its own.
const closeWait = 2 * time.Second

// Bytes of each connection's read buffer beyond its longest frame.
const readSpare = 64 << 10

type options struct {
	target      *url.URL
	connections int
	inFlight    int
	messages    int
	bytes       int
	deflate     bool
	timeout     time.Duration
}

// The message of a run: pattern bytes that compress, as text of a JSON document does.
func payload(length int) []byte {
	const unit = `{"id":12345,"name":"colibri","tags":["websocket","echo"],"ok":true}`
	return bytes.Repeat([]byte(unit), length/len(unit)+1)[:length]
}

// RFC 7692 §7.2.1: the DEFLATE stream of one message, flushed, without its last 4 bytes.
func compressed(message []byte) ([]byte, error) {
	var out bytes.Buffer
	writer, err := flate.NewWriter(&out, flate.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err = writer.Write(message); err != nil {
		return nil, err
	}
	if err = writer.Flush(); err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(out.Bytes(), syncTail) {
		return nil, errors.New("a flushed DEFLATE stream does not end with 00 00 ff ff")
	}
	return out.Bytes()[:out.Len()-len(syncTail)], nil
}

// RFC 6455 §5.2: one frame of a client, with FIN set, masked with key.
func frame(opcode byte, rsv1 bool, body []byte, key [4]byte) []byte {
	first := 0x80 | opcode
	if rsv1 {
		first |= 0x40
	}
	out := []byte{first}
	switch {
	case len(body) <= 125:
		out = append(out, 0x80|byte(len(body)))
	case len(body) <= 0xffff:
		out = append(out, 0x80|126, byte(len(body)>>8), byte(len(body)))
	default:
		out = append(out, 0x80|127)
		for shift := 56; shift >= 0; shift -= 8 {
			out = append(out, byte(uint64(len(body))>>shift))
		}
	}
	out = append(out, key[:]...)
	for index, value := range body {
		out = append(out, value^key[index%4])
	}
	return out
}

// A frame's header, read from the start of data. size is the header's length, and ok is false
// while data holds less than the header.
type header struct {
	fin, rsv1, masked bool
	opcode            byte
	length            int
	size              int
}

func readHeader(data []byte) (header, bool, error) {
	if len(data) < 2 {
		return header{}, false, nil
	}
	head := header{fin: data[0]&0x80 != 0, rsv1: data[0]&0x40 != 0, opcode: data[0] & 0x0f, masked: data[1]&0x80 != 0, size: 2}
	if data[0]&0x30 != 0 {
		return head, false, errors.New("a frame with RSV2 or RSV3 set")
	}
	length := uint64(data[1] & 0x7f)
	extra := 0
	if length == 126 {
		extra = 2
	} else if length == 127 {
		extra = 8
	}
	if len(data) < 2+extra {
		return head, false, nil
	}
	if extra > 0 {
		length = 0
		for _, value := range data[2 : 2+extra] {
			length = length<<8 | uint64(value)
		}
	}
	// RFC 6455 §5.1: a server masks no frame.
	if head.masked {
		return head, false, errors.New("a masked frame from the server")
	}
	if length > 1<<30 {
		return head, false, fmt.Errorf("a frame of %d bytes", length)
	}
	head.length, head.size = int(length), 2+extra
	return head, true, nil
}

type connection struct {
	conn     net.Conn
	run      *options
	message  []byte
	batch    []byte
	frameLen int
	key      [4]byte
	inflater io.ReadCloser
	inflated bytes.Buffer
	// The message that the frames read so far carry, and whether its first frame set RSV1.
	partial    []byte
	partialSet bool
	compressed bool
	echoed     int
}

// RFC 6455 §4.1 and §4.2.2: the opening handshake, and the checks of the server's answer.
func (c *connection) handshake() error {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	key := base64.StdEncoding.EncodeToString(nonce)
	request := "GET " + c.run.target.RequestURI() + " HTTP/1.1\r\nHost: " + c.run.target.Host +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n"
	if c.run.deflate {
		request += "Sec-WebSocket-Extensions: " + deflateOffer + "\r\n"
	}
	if _, err := c.conn.Write([]byte(request + "\r\n")); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(c.conn, 4096)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("the handshake's answer is %s", response.Status)
	}
	digest := sha1.Sum([]byte(key + acceptGUID))
	if response.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(digest[:]) {
		return errors.New("the handshake's Sec-WebSocket-Accept is not the key's")
	}
	if reader.Buffered() > 0 {
		return errors.New("the server sent bytes before the first message")
	}
	return c.agreed(response.Header.Get("Sec-WebSocket-Extensions"))
}

// RFC 7692 §7.1.1.1: with -deflate the server must agree permessage-deflate and its own
// no_context_takeover, since each echo is inflated alone. Without it, no extension is agreed.
func (c *connection) agreed(extensions string) error {
	if !c.run.deflate {
		if extensions != "" {
			return fmt.Errorf("the server agreed %q, which the client did not offer", extensions)
		}
		return nil
	}
	if !strings.Contains(extensions, "permessage-deflate") || !strings.Contains(extensions, "server_no_context_takeover") {
		return fmt.Errorf("the server agreed %q, not permessage-deflate with server_no_context_takeover", extensions)
	}
	return nil
}

// RFC 7692 §7.2.2: the message that one compressed echo holds.
func (c *connection) inflate(body []byte) ([]byte, error) {
	source := io.MultiReader(bytes.NewReader(body), bytes.NewReader(syncTail), bytes.NewReader(finalBlock))
	if c.inflater == nil {
		c.inflater = flate.NewReader(source)
	} else if err := c.inflater.(flate.Resetter).Reset(source, nil); err != nil {
		return nil, err
	}
	c.inflated.Reset()
	if _, err := c.inflated.ReadFrom(c.inflater); err != nil {
		return nil, err
	}
	return c.inflated.Bytes(), nil
}

// One whole message from the server: it must be the message of the run.
func (c *connection) echo(body []byte, compressed bool) error {
	if compressed != c.run.deflate {
		return fmt.Errorf("an echo with RSV1 %v where the run's -deflate is %v", compressed, c.run.deflate)
	}
	if compressed {
		var err error
		if body, err = c.inflate(body); err != nil {
			return fmt.Errorf("an echo does not inflate: %w", err)
		}
	}
	if !bytes.Equal(body, c.message) {
		return fmt.Errorf("an echo of %d bytes is not the message of %d bytes", len(body), len(c.message))
	}
	c.echoed++
	return nil
}

// One frame of the server (RFC 6455 §5.4 to §5.6): a data frame, a continuation, or a Ping,
// which gets its Pong.
func (c *connection) take(head header, body []byte) error {
	switch head.opcode {
	case 0x1, 0x2:
		if c.partialSet {
			return errors.New("a data frame inside a fragmented message")
		}
		if head.fin {
			return c.echo(body, head.rsv1)
		}
		c.partial, c.partialSet, c.compressed = append(c.partial[:0], body...), true, head.rsv1
	case 0x0:
		if !c.partialSet {
			return errors.New("a continuation frame with no message")
		}
		c.partial = append(c.partial, body...)
		if head.fin {
			c.partialSet = false
			return c.echo(c.partial, c.compressed)
		}
	case 0x9:
		_, err := c.conn.Write(frame(0xA, false, body, c.key))
		return err
	case 0xA:
	default:
		return fmt.Errorf("a frame with opcode %#x", head.opcode)
	}
	return nil
}

// Takes each whole frame of data, and returns the bytes of the frame that is not whole yet.
func (c *connection) frames(data []byte) ([]byte, error) {
	for {
		head, whole, err := readHeader(data)
		if err != nil {
			return nil, err
		}
		if !whole || len(data) < head.size+head.length {
			return data, nil
		}
		if err = c.take(head, data[head.size:head.size+head.length]); err != nil {
			return nil, err
		}
		data = data[head.size+head.length:]
	}
}

// Sends `messages` messages and reads their echoes, with c.run.inFlight on their way at most.
func (c *connection) exchange(messages int) error {
	buffer := make([]byte, 2*len(c.message)+readSpare)
	held, sent := 0, 0
	for c.echoed < messages {
		room := min(c.run.inFlight-(sent-c.echoed), messages-sent)
		if room > 0 {
			if _, err := c.conn.Write(c.batch[:room*c.frameLen]); err != nil {
				return err
			}
			sent += room
		}
		if held == len(buffer) {
			return errors.New("a frame longer than the read buffer")
		}
		count, err := c.conn.Read(buffer[held:])
		if err != nil {
			return err
		}
		rest, err := c.frames(buffer[:held+count])
		if err != nil {
			return err
		}
		held = copy(buffer, rest)
	}
	return nil
}

// RFC 6455 §7.1.2: the closing handshake, with the status code 1000. The server's Close frame,
// or the end of the connection, ends the wait.
func (c *connection) close() {
	c.conn.SetDeadline(time.Now().Add(closeWait))
	if _, err := c.conn.Write(frame(0x8, false, []byte{0x03, 0xe8}, c.key)); err == nil {
		io.Copy(io.Discard, c.conn)
	}
	c.conn.Close()
}

func open(run *options, message, wire []byte) (*connection, error) {
	conn, err := net.Dial("tcp", run.target.Host)
	if err != nil {
		return nil, err
	}
	c := &connection{conn: conn, run: run, message: message}
	if _, err = rand.Read(c.key[:]); err != nil {
		return nil, err
	}
	one := frame(0x2, run.deflate, wire, c.key)
	c.frameLen, c.batch = len(one), bytes.Repeat(one, run.inFlight)
	if err = c.handshake(); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func read() (*options, error) {
	run := &options{}
	target := flag.String("url", "", "the echo route, as ws://host:port/path")
	flag.IntVar(&run.connections, "connections", 1, "the connections of the run")
	flag.IntVar(&run.inFlight, "in-flight", 1, "the messages on their way on each connection, at most")
	flag.IntVar(&run.messages, "messages", 1, "the messages of the run, over all of its connections")
	flag.IntVar(&run.bytes, "bytes", 64, "the bytes of each message")
	flag.BoolVar(&run.deflate, "deflate", false, "offer permessage-deflate, and send and require compressed messages")
	flag.DurationVar(&run.timeout, "timeout", 2*time.Minute, "the longest a run takes")
	flag.Parse()
	parsed, err := url.Parse(*target)
	if err != nil || parsed.Scheme != "ws" || parsed.Host == "" {
		return nil, fmt.Errorf("-url names no ws:// address: %q", *target)
	}
	run.target = parsed
	if run.connections < 1 || run.inFlight < 1 || run.bytes < 1 || run.messages < run.connections {
		return nil, errors.New("-connections, -in-flight and -bytes are 1 at least, and -messages one for each connection at least")
	}
	return run, nil
}

// Opens each connection, then runs every exchange at once. It returns the echoes that the
// connections read, and the errors of the ones that failed.
func load(run *options) (int, time.Duration, []error) {
	message := payload(run.bytes)
	wire := message
	if run.deflate {
		var err error
		if wire, err = compressed(message); err != nil {
			return 0, 0, []error{err}
		}
	}
	connections := make([]*connection, 0, run.connections)
	for range run.connections {
		c, err := open(run, message, wire)
		if err != nil {
			return 0, 0, []error{err}
		}
		c.conn.SetDeadline(time.Now().Add(run.timeout))
		connections = append(connections, c)
	}
	failures := make([]error, len(connections))
	var group sync.WaitGroup
	started := time.Now()
	for index, c := range connections {
		// The first connections take the messages that do not divide evenly.
		share := run.messages / run.connections
		if index < run.messages%run.connections {
			share++
		}
		group.Add(1)
		go func() {
			defer group.Done()
			failures[index] = c.exchange(share)
		}()
	}
	group.Wait()
	elapsed := time.Since(started)
	echoed := 0
	var failed []error
	for index, c := range connections {
		echoed += c.echoed
		if failures[index] != nil {
			failed = append(failed, failures[index])
		}
		c.close()
	}
	return echoed, elapsed, failed
}

func main() {
	run, err := read()
	if err != nil {
		fmt.Fprintln(os.Stderr, "websocket-load:", err)
		os.Exit(2)
	}
	echoed, elapsed, failed := load(run)
	deflate := "off"
	if run.deflate {
		deflate = "on"
	}
	fmt.Printf("websocket-load: %s, %d connections, %d in flight on each, %d-byte messages, permessage-deflate %s\n",
		run.target, run.connections, run.inFlight, run.bytes, deflate)
	fmt.Printf("messages: %d planned, %d echoed, %d connections failed\n", run.messages, echoed, len(failed))
	if elapsed > 0 {
		fmt.Printf("finished in %.3fs, %.1f messages/s\n", elapsed.Seconds(), float64(echoed)/elapsed.Seconds())
	}
	for _, failure := range failed {
		fmt.Fprintln(os.Stderr, "websocket-load:", failure)
	}
	if !passed(run.messages, echoed, failed) {
		os.Exit(1)
	}
}

// Whether a run passed: no connection failed, and each planned message was echoed.
func passed(planned, echoed int, failed []error) bool {
	return len(failed) == 0 && echoed == planned
}
