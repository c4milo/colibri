// The load of bench/run.sh --websocket (design §8 step 128): a WebSocket client that sends a
// fixed count of binary messages to an echo route and reads each echo. It is written from RFC
// 6455 and RFC 7692 over Go's standard library alone, so it shares no code with colibri or with
// a server it loads.
//
//	websocket-load -url ws://127.0.0.1:18480/echo -connections 8 -in-flight 16 -messages 200000 -bytes 64 [-deflate]
//
// Each connection keeps -in-flight messages on their way at most. It writes every message that
// its window has space for in one write, then reads echoes, so a server reads several messages
// at once when it is the slower side. Every message of a run holds the same bytes. With
// -deflate the client offers permessage-deflate with no context takeover on either side, sends
// each message compressed, and requires each echo compressed.
//
// The tool compares each echo with the message, byte for byte. It prints the count of echoes
// and exits 0 only when every message of the run was echoed whole.
//
// With -seconds and no -rates, it sends for that long in place of a count of messages, and
// prints the echoes a second that it read in that time (timed.go, design §8 step 131). With
// -rates, it sends at each rate in turn for -seconds, each message at its planned instant, and
// prints one line of JSON for each rate: the latency of the echoes, each from its planned
// instant, and which side was the limit (rate.go).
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
	// The time of a timed run, or of each rate of a ladder, and the ladder's rates, workers and
	// the server's process (timed.go and rate.go).
	seconds time.Duration
	rates   []int
	workers int
	pid     int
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
	// One compressed echo with its tail, and the reader that the inflater reads it from: both
	// are kept, so an echo allocates nothing.
	deflated []byte
	source   bytes.Reader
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
	c.deflated = append(append(append(c.deflated[:0], body...), syncTail...), finalBlock...)
	c.source.Reset(c.deflated)
	if c.inflater == nil {
		c.inflater = flate.NewReader(&c.source)
	} else if err := c.inflater.(flate.Resetter).Reset(&c.source, nil); err != nil {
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
		space := min(c.run.inFlight-(sent-c.echoed), messages-sent)
		if space > 0 {
			if _, err := c.conn.Write(c.batch[:space*c.frameLen]); err != nil {
				return err
			}
			sent += space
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

// Opens each connection of a run, with its handshake done.
func connect(run *options) ([]*connection, error) {
	message := payload(run.bytes)
	wire := message
	if run.deflate {
		var err error
		if wire, err = compressed(message); err != nil {
			return nil, err
		}
	}
	connections := make([]*connection, 0, run.connections)
	for range run.connections {
		c, err := open(run, message, wire)
		if err != nil {
			return nil, err
		}
		connections = append(connections, c)
	}
	return connections, nil
}

// The options that `arguments` name, or why they are no run.
func read(arguments []string) (*options, error) {
	run := &options{}
	flags := flag.NewFlagSet("websocket-load", flag.ContinueOnError)
	target := flags.String("url", "", "the echo route, as ws://host:port/path")
	flags.IntVar(&run.connections, "connections", 1, "the connections of the run")
	flags.IntVar(&run.inFlight, "in-flight", 1, "the messages on their way on each connection, at most")
	flags.IntVar(&run.messages, "messages", 1, "the messages of the run, over all of its connections")
	flags.IntVar(&run.bytes, "bytes", 64, "the bytes of each message")
	flags.BoolVar(&run.deflate, "deflate", false, "offer permessage-deflate, and send and require compressed messages")
	flags.DurationVar(&run.timeout, "timeout", 2*time.Minute, "the longest a run of -messages takes")
	flags.DurationVar(&run.seconds, "seconds", 0, "send for this long in place of -messages, or at each rate of -rates")
	rates := flags.String("rates", "", "the messages a second of each step of a ladder, joined by commas, each higher than the one before")
	flags.IntVar(&run.workers, "workers", 2, "the threads that send and read a ladder")
	flags.IntVar(&run.pid, "pid", 0, "the server's process, whose share of a core a ladder reads from /proc, when not 0")
	if err := flags.Parse(arguments); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(*target)
	if err != nil || parsed.Scheme != "ws" || parsed.Host == "" {
		return nil, fmt.Errorf("-url names no ws:// address: %q", *target)
	}
	run.target = parsed
	if run.connections < 1 || run.inFlight < 1 || run.bytes < 1 {
		return nil, errors.New("-connections, -in-flight and -bytes are 1 at least")
	}
	if run.seconds == 0 && run.messages < run.connections {
		return nil, errors.New("-messages is one for each connection at least")
	}
	if run.rates, err = ladderRates(*rates, run); err != nil {
		return nil, err
	}
	return run, nil
}

// Opens each connection, then runs every exchange at once. It returns the echoes that the
// connections read, and the errors of the ones that failed.
func load(run *options) (int, time.Duration, []error) {
	connections, err := connect(run)
	if err != nil {
		return 0, 0, []error{err}
	}
	for _, c := range connections {
		c.conn.SetDeadline(time.Now().Add(run.timeout))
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
	run, err := read(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "websocket-load:", err)
		os.Exit(2)
	}
	if len(run.rates) > 0 {
		os.Exit(ladder(run, os.Stdout))
	}
	if run.seconds > 0 {
		os.Exit(timed(run, os.Stdout))
	}
	echoed, elapsed, failed := load(run)
	fmt.Println(settings(run))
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

// The first line of each run: the settings that bench/report.py checks against the input.
func settings(run *options) string {
	deflate := "off"
	if run.deflate {
		deflate = "on"
	}
	return fmt.Sprintf("websocket-load: %s, %d connections, %d in flight on each, %d-byte messages, permessage-deflate %s",
		run.target, run.connections, run.inFlight, run.bytes, deflate)
}

// Whether a run passed: no connection failed, and each planned message was echoed.
func passed(planned, echoed int, failed []error) bool {
	return len(failed) == 0 && echoed == planned
}
