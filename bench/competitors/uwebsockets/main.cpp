// uWebSockets, one of the alternatives of bench/run.sh --websocket (design §8 step 128). A
// WebSocket connection to /echo gets each message back, as the echo server of the library's
// examples does, on one thread, on the core run.sh pins it to. The server agrees
// permessage-deflate when a client offers it, with no context takeover on either side
// (SHARED_COMPRESSOR and SHARED_DECOMPRESSOR), and sends a message compressed when it came
// compressed.
//
//   colibri-bench-uwebsockets --port <port>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string_view>

#include "App.h"

namespace {

// A message's length at most, in bytes: past each message that the load sends.
constexpr unsigned int payload_len_max = 1024 * 1024;
// The bytes that a connection may hold for a slow peer before a send drops a message.
constexpr unsigned int backpressure_len_max = 16 * 1024 * 1024;
// The seconds that a connection may stay silent.
constexpr unsigned short idle_seconds = 120;

struct PerSocketData {};

int port_of(int argc, char **argv) {
    for (int index = 1; index + 1 < argc; index++) {
        if (std::strcmp(argv[index], "--port") == 0) {
            return std::atoi(argv[index + 1]);
        }
    }
    return -1;
}

}  // namespace

int main(int argc, char **argv) {
    const int port = port_of(argc, argv);
    if (port < 0) {
        std::cerr << "usage: colibri-bench-uwebsockets --port <port>" << std::endl;
        return 2;
    }
    uWS::App app;
    app.ws<PerSocketData>("/echo", {
        .compression = uWS::CompressOptions(uWS::SHARED_COMPRESSOR | uWS::SHARED_DECOMPRESSOR),
        .maxPayloadLength = payload_len_max,
        .idleTimeout = idle_seconds,
        .maxBackpressure = backpressure_len_max,
        .message = [](auto *socket, std::string_view message, uWS::OpCode opcode) {
            // The fourth argument asks for a compressed echo where the connection agreed
            // permessage-deflate, as the message came.
            socket->send(message, opcode, true);
        },
    });
    app.listen("127.0.0.1", port, [port](auto *listen_socket) {
        if (listen_socket == nullptr) {
            std::cerr << "colibri-bench-uwebsockets: port " << port << " is in use" << std::endl;
            std::exit(1);
        }
        std::cout << "listening on port " << us_socket_local_port(0, (us_socket_t *) listen_socket) << std::endl;
    });
    app.run();
    return 0;
}
