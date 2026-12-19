// gorilla/websocket on Go's net/http, one of the alternatives of bench/run.sh --websocket (design
// §8 step 128). GET /echo opens a WebSocket connection and sends each message back, as the echo
// example of the library does, with GOMAXPROCS=1, since the judge pins it to one core. It agrees
// permessage-deflate when a client offers it, with no context takeover, which is all that the
// library has, and compresses at the library's default level.
//
//	colibri-bench-gorilla --port <port>
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"runtime"

	"github.com/gorilla/websocket"
)

// The bytes of each connection's read and write buffers: colibri's test server reads 16,384 bytes
// at a time too.
const bufferBytes = 16384

var upgrader = websocket.Upgrader{
	ReadBufferSize:    bufferBytes,
	WriteBufferSize:   bufferBytes,
	EnableCompression: true,
}

func echo(writer http.ResponseWriter, request *http.Request) {
	connection, err := upgrader.Upgrade(writer, request, nil)
	if err != nil {
		return
	}
	defer connection.Close()
	for {
		kind, message, err := connection.ReadMessage()
		if err != nil {
			return
		}
		if err = connection.WriteMessage(kind, message); err != nil {
			return
		}
	}
}

func main() {
	port := flag.Int("port", 0, "the port to listen on")
	flag.Parse()
	runtime.GOMAXPROCS(1)
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		panic(err)
	}
	fmt.Printf("listening on port %d\n", listener.Addr().(*net.TCPAddr).Port)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /echo", echo)
	if err = http.Serve(listener, mux); err != nil {
		panic(err)
	}
}
