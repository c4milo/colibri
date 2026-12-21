package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// What the test's echo server does beside an echo.
type behavior struct {
	deflate   bool   // agree permessage-deflate
	fragments bool   // send each echo in two frames
	ping      bool   // send a Ping before each echo, and require its Pong before the next message
	corrupt   bool   // change the last byte of each echo
	masked    bool   // mask each echo, which RFC 6455 §5.1 forbids a server
	stopAfter int    // close the connection after this many echoes, when not 0
	plain     []byte // send these bytes with RSV1 clear in place of each echo, when not nil
	window    int    // when not 0, echo late, and close when more messages than this wait for an echo
}

// A server's frame: not masked, unless the behavior asks for the fault.
func serverFrame(first byte, body []byte, masked bool) []byte {
	out := []byte{first}
	mask := byte(0)
	if masked {
		mask = 0x80
	}
	switch {
	case len(body) <= 125:
		out = append(out, mask|byte(len(body)))
	case len(body) <= 0xffff:
		out = append(out, mask|126, byte(len(body)>>8), byte(len(body)))
	default:
		out = append(out, mask|127, 0, 0, 0, 0, byte(len(body)>>24), byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	}
	if masked {
		out = append(out, 0, 0, 0, 0)
	}
	return append(out, body...)
}

// Reads one frame of a client and returns its first byte and its body, with the mask removed.
func clientFrame(reader *bufio.Reader) (byte, []byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(reader, head); err != nil {
		return 0, nil, err
	}
	length := int(head[1] & 0x7f)
	extra := map[int]int{126: 2, 127: 8}[length]
	if extra > 0 {
		wide := make([]byte, extra)
		if _, err := io.ReadFull(reader, wide); err != nil {
			return 0, nil, err
		}
		length = 0
		for _, value := range wide {
			length = length<<8 | int(value)
		}
	}
	rest := make([]byte, 4+length)
	if _, err := io.ReadFull(reader, rest); err != nil {
		return 0, nil, err
	}
	for index := range rest[4:] {
		rest[4+index] ^= rest[index%4]
	}
	return head[0], rest[4:], nil
}

func (b behavior) echo(conn net.Conn, first byte, body []byte) {
	if b.plain != nil {
		first, body = first&^0x40, b.plain
	}
	if b.corrupt {
		body[len(body)-1] ^= 0x01
	}
	if b.ping {
		conn.Write(serverFrame(0x89, []byte("ping"), false))
	}
	if b.fragments {
		half := len(body) / 2
		conn.Write(serverFrame(first&^0x80, body[:half], b.masked))
		conn.Write(serverFrame(0x80, body[half:], b.masked))
		return
	}
	conn.Write(serverFrame(first, body, b.masked))
}

func (b behavior) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	digest := sha1.Sum([]byte(request.Header.Get("Sec-WebSocket-Key") + acceptGUID))
	answer := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(digest[:]) + "\r\n"
	if b.deflate && strings.Contains(request.Header.Get("Sec-WebSocket-Extensions"), "permessage-deflate") {
		answer += "Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n"
	}
	conn.Write([]byte(answer + "\r\n"))
	if b.window > 0 {
		b.hold(conn, reader)
		return
	}
	echoes, pongs := 0, 0
	for {
		first, body, err := clientFrame(reader)
		if err != nil || first&0x0f == 0x8 {
			conn.Write(serverFrame(0x88, []byte{0x03, 0xe8}, false))
			return
		}
		if first&0x0f == 0xA {
			pongs++
			continue
		}
		if b.ping && pongs == 0 && echoes > 0 {
			return
		}
		b.echo(conn, first, body)
		echoes++
		if echoes == b.stopAfter {
			return
		}
	}
}

// How long the server of `window` waits for a frame before it sends one echo.
const holdWait = 10 * time.Millisecond

// Echoes one message each time the client sends nothing for holdWait, and closes the connection
// with no echo when more than b.window messages wait for one.
func (b behavior) hold(conn net.Conn, reader *bufio.Reader) {
	type message struct {
		first byte
		body  []byte
	}
	var unechoed []message
	for {
		conn.SetReadDeadline(time.Now().Add(holdWait))
		first, body, err := clientFrame(reader)
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			if len(unechoed) > 0 {
				b.echo(conn, unechoed[0].first, unechoed[0].body)
				unechoed = unechoed[1:]
			}
			continue
		}
		if err != nil || first&0x0f == 0x8 {
			return
		}
		if unechoed = append(unechoed, message{first, body}); len(unechoed) > b.window {
			return
		}
	}
}

// Starts the echo server and returns the options of a run against it.
func against(t *testing.T, b behavior, run options) *options {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go b.serve(conn)
		}
	}()
	run.target = &url.URL{Scheme: "ws", Host: listener.Addr().String(), Path: "/echo"}
	run.timeout = 10 * time.Second
	return &run
}

func TestFrameHeaderAtEachLength(t *testing.T) {
	key := [4]byte{1, 2, 3, 4}
	for length, size := range map[int]int{0: 6, 125: 6, 126: 8, 65535: 8, 65536: 14} {
		body := bytes.Repeat([]byte{0xAB}, length)
		wire := frame(0x2, false, body, key)
		if len(wire) != size+length {
			t.Fatalf("a frame of %d bytes has %d bytes, not %d", length, len(wire), size+length)
		}
		if wire[0] != 0x82 || wire[1]&0x80 == 0 {
			t.Fatalf("a frame of %d bytes starts %#x %#x", length, wire[0], wire[1])
		}
		// A client's header, with the mask bit cleared, reads back as the same length.
		plain := append([]byte{wire[0], wire[1] & 0x7f}, wire[2:size-4]...)
		head, whole, err := readHeader(plain)
		if err != nil || !whole || head.length != length || head.size != size-4 {
			t.Fatalf("a header of %d bytes read as %+v, %v, %v", length, head, whole, err)
		}
		if length > 0 && wire[size] != 0xAB^key[0] {
			t.Fatalf("the first byte of a frame of %d bytes is not masked", length)
		}
	}
	if wire := frame(0x2, true, nil, key); wire[0] != 0xC2 {
		t.Fatalf("a compressed frame starts %#x, not 0xc2", wire[0])
	}
}

func TestReadHeaderRefusesAndWaits(t *testing.T) {
	if _, whole, err := readHeader([]byte{0x82}); whole || err != nil {
		t.Fatal("one byte is no whole header")
	}
	if _, whole, err := readHeader([]byte{0x82, 126, 0x01}); whole || err != nil {
		t.Fatal("a 16-bit length with one byte is no whole header")
	}
	if _, _, err := readHeader([]byte{0x82, 0x81, 0, 0, 0, 0}); err == nil {
		t.Fatal("a masked frame from a server passed")
	}
	if _, _, err := readHeader([]byte{0xA2, 0x01}); err == nil {
		t.Fatal("a frame with RSV2 passed")
	}
}

func TestCompressedMessageInflates(t *testing.T) {
	message := payload(1024)
	wire, err := compressed(message)
	if err != nil || len(wire) >= len(message) || bytes.HasSuffix(wire, syncTail) {
		t.Fatalf("1,024 bytes compressed to %d bytes, %v", len(wire), err)
	}
	c := &connection{}
	for range 2 {
		if back, err := c.inflate(wire); err != nil || !bytes.Equal(back, message) {
			t.Fatalf("the compressed message does not inflate to the message: %v", err)
		}
	}
}

func TestLoadCountsEachEcho(t *testing.T) {
	cases := map[string]struct {
		server behavior
		run    options
	}{
		"small":           {behavior{}, options{connections: 3, inFlight: 4, messages: 100, bytes: 64}},
		"one":             {behavior{}, options{connections: 1, inFlight: 1, messages: 1, bytes: 1}},
		"long":            {behavior{}, options{connections: 2, inFlight: 2, messages: 9, bytes: 70000}},
		"fragments":       {behavior{fragments: true}, options{connections: 2, inFlight: 3, messages: 20, bytes: 300}},
		"ping":            {behavior{ping: true}, options{connections: 1, inFlight: 1, messages: 5, bytes: 64}},
		"compressed":      {behavior{deflate: true}, options{connections: 2, inFlight: 4, messages: 30, bytes: 1024, deflate: true}},
		"a window of two": {behavior{window: 2}, options{connections: 1, inFlight: 2, messages: 8, bytes: 64}},
		"compressed in fragments": {behavior{deflate: true, fragments: true},
			options{connections: 1, inFlight: 2, messages: 10, bytes: 1024, deflate: true}},
	}
	for name, test := range cases {
		echoed, _, failed := load(against(t, test.server, test.run))
		if len(failed) != 0 || echoed != test.run.messages {
			t.Fatalf("%s: %d of %d echoed, failures %v", name, echoed, test.run.messages, failed)
		}
	}
}

func TestLoadFailsWhereAnEchoIsWrong(t *testing.T) {
	cases := map[string]struct {
		server behavior
		run    options
	}{
		"a changed byte": {behavior{corrupt: true}, options{connections: 1, inFlight: 2, messages: 4, bytes: 64}},
		"a masked echo":  {behavior{masked: true}, options{connections: 1, inFlight: 2, messages: 4, bytes: 64}},
		"an early close": {behavior{stopAfter: 3}, options{connections: 1, inFlight: 2, messages: 8, bytes: 64}},
		"no extension":   {behavior{}, options{connections: 1, inFlight: 1, messages: 2, bytes: 1024, deflate: true}},
		"an echo not compressed": {behavior{deflate: true, plain: payload(1024)},
			options{connections: 1, inFlight: 1, messages: 2, bytes: 1024, deflate: true}},
		"a compressed echo with a changed byte": {behavior{deflate: true, corrupt: true},
			options{connections: 1, inFlight: 1, messages: 2, bytes: 1024, deflate: true}},
	}
	for name, test := range cases {
		echoed, _, failed := load(against(t, test.server, test.run))
		if len(failed) == 0 {
			t.Fatalf("%s: the run passed with %d echoes", name, echoed)
		}
		if echoed >= test.run.messages {
			t.Fatalf("%s: every message counted as echoed", name)
		}
	}
}

func TestPassedNeedsEachEchoAndNoFailure(t *testing.T) {
	if !passed(8, 8, nil) {
		t.Fatal("a whole run did not pass")
	}
	if passed(8, 7, nil) || passed(8, 8, []error{io.EOF}) {
		t.Fatal("a run with a missing echo or a failed connection passed")
	}
}

func TestOptionsNameOneKindOfRun(t *testing.T) {
	target := []string{"-url", "ws://127.0.0.1:1/echo", "-connections", "4"}
	with := func(more ...string) []string { return append(append([]string{}, target...), more...) }
	// A run of -messages sends one on each connection at least.
	if _, err := read(with("-messages", "3")); err == nil || !strings.Contains(err.Error(), "-messages is one for each connection") {
		t.Fatalf("3 messages on 4 connections: %v", err)
	}
	if run, err := read(with("-messages", "4")); err != nil || run.messages != 4 || run.seconds != 0 || run.rates != nil {
		t.Fatalf("4 messages on 4 connections: %+v, %v", run, err)
	}
	// A timed run and a ladder count no messages before they start.
	if run, err := read(with("-seconds", "2s")); err != nil || run.seconds != 2*time.Second || run.rates != nil {
		t.Fatalf("a timed run: %+v, %v", run, err)
	}
	run, err := read(with("-seconds", "5s", "-rates", "100,200", "-in-flight", "64", "-workers", "2", "-pid", "7", "-deflate"))
	if err != nil || len(run.rates) != 2 || run.rates[1] != 200 || run.inFlight != 64 || run.workers != 2 || run.pid != 7 || !run.deflate {
		t.Fatalf("a ladder: %+v, %v", run, err)
	}
	for name, wrong := range map[string][]string{
		"no address":            {"-connections", "4"},
		"an address of http":    {"-url", "http://127.0.0.1:1/echo"},
		"no connection":         {"-url", "ws://127.0.0.1:1/echo", "-connections", "0"},
		"a ladder with no time": with("-rates", "100"),
		"an option of no run":   with("-messages", "4", "-streams", "2"),
	} {
		if _, err := read(wrong); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
}
