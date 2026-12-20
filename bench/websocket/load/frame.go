// The frames of the load (main.go): the message of a run, its compressed form, a client's frame
// and the header of a server's, from RFC 6455 §5.2 and RFC 7692 §7.2.
package main

import (
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
)

// RFC 7692 §7.2.1 and §7.2.2: a sender removes these 4 bytes from the end of a compressed
// message, and a receiver appends them. finalBlock ends the DEFLATE stream for Go's reader.
var syncTail = []byte{0x00, 0x00, 0xff, 0xff}
var finalBlock = []byte{0x01, 0x00, 0x00, 0xff, 0xff}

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
