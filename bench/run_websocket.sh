# shellcheck shell=bash
#
# The WebSocket inputs of bench/run.sh --websocket (design §8 step 128, decision 193): the load
# that each input sends, the echo servers of the alternatives, and the checks of a server before
# its measurement. Each server echoes the binary messages of bench/websocket/load on GET /echo:
# colibri's test-only server with `--routes websocket`, and with --competitors uWebSockets,
# gorilla/websocket, tokio-tungstenite and Node's ws, from bench/competitors/. A unit is one
# message that the server echoed. run.sh sources this file after it builds colibri's servers.
#
# run.sh assigns the variables that this file reads, and reads the ones that it assigns, as
# run_h3.sh does. Check the two files with `shellcheck bench/run.sh`.

# The connections of each load: the tunnels that one worker of colibri's test server holds at once
# (src/testing/constants_websocket.zig).
readonly websocket_connections=8
# websocket-small-many: messages of 64 bytes, shorter than a frame with a 16-bit length, 16 on
# their way on each connection.
readonly websocket_small_len=64
readonly websocket_small_messages=400000
readonly websocket_small_in_flight=16
# websocket-large-many: messages of 16 KiB, which colibri's route echoes in one frame, 4 on their
# way on each connection. A round moves 625 MiB each way.
readonly websocket_large_len=16384
readonly websocket_large_messages=40000
readonly websocket_large_in_flight=4
# websocket-deflate-many: messages of 1,024 bytes that compress, under permessage-deflate with no
# context takeover (RFC 7692 §7.1.1), which the server inflates and compresses again.
readonly websocket_deflate_len=1024
readonly websocket_deflate_messages=100000
readonly websocket_deflate_in_flight=16
# The messages of the warm-up before each measurement, which is never counted.
readonly websocket_warm_messages=8000
# uWebSockets has no package: the run clones its release tag, and requires the commit that the tag
# named when this file was written.
readonly uwebsockets_tag=v20.81.0
readonly uwebsockets_commit=045bbc11ef4f3ec933c112579d3e8922302a798b
readonly uwebsockets_url=https://github.com/uNetworking/uWebSockets

# The runs by rate, --throughput and --latency (design §8 step 131).
# shellcheck source-path=SCRIPTDIR source=run_websocket_rates.sh
source "$repository_root/bench/run_websocket_rates.sh"
check_websocket_options

# The load of each WebSocket input, as a script of its own, since perf runs it under sudo:
# websocket_load.sh <input> <port> [messages].
cat >"$scratch/websocket_load.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
case "\$1" in
  websocket-small-many) options=(-bytes ${websocket_small_len} -in-flight ${websocket_small_in_flight} -messages "\${3:-${websocket_small_messages}}") ;;
  websocket-large-many) options=(-bytes ${websocket_large_len} -in-flight ${websocket_large_in_flight} -messages "\${3:-${websocket_large_messages}}") ;;
  websocket-deflate-many) options=(-bytes ${websocket_deflate_len} -in-flight ${websocket_deflate_in_flight} -messages "\${3:-${websocket_deflate_messages}}" -deflate) ;;
  *) echo "websocket_load.sh: no input \$1" >&2; exit 2 ;;
esac
exec ${scratch}/websocket-load -url "ws://127.0.0.1:\$2/echo" -connections ${websocket_connections} "\${options[@]}"
EOF

echo "run.sh: building bench/websocket/load" >&2
(cd "$repository_root/bench/websocket/load" && go build -trimpath -o "$scratch/websocket-load" .)

write_websocket_rate_loads

# Clones uWebSockets at its tag with uSockets, its one submodule that a server needs, and builds
# the echo server as the project's own Makefile builds its examples, with no TLS.
build_uwebsockets() {
  local source="$scratch/uwebsockets-source" objects="$scratch/uwebsockets-objects" found
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$uwebsockets_tag" "$uwebsockets_url" "$source"
  found="$(git -C "$source" rev-parse HEAD)"
  if [ "$found" != "$uwebsockets_commit" ]; then
    echo "run.sh: uWebSockets $uwebsockets_tag is commit $found, not $uwebsockets_commit" >&2
    exit 1
  fi
  git -C "$source" submodule --quiet update --init --depth 1 uSockets
  mkdir -p "$objects"
  (cd "$objects" && cc -DLIBUS_NO_SSL -std=c11 -O3 -I "$source/uSockets/src" -c \
    "$source"/uSockets/src/*.c "$source"/uSockets/src/eventing/*.c "$source"/uSockets/src/crypto/*.c)
  c++ -DLIBUS_NO_SSL -std=c++20 -O3 -I "$source/src" -I "$source/uSockets/src" \
    "$repository_root/bench/competitors/uwebsockets/main.cpp" "$objects"/*.o -lz -o "$scratch/uwebsockets"
}

if [ -n "$competitors" ] && wants uwebsockets; then
  echo "run.sh: building uWebSockets" >&2
  build_uwebsockets
fi
if [ -n "$competitors" ] && wants gorilla; then
  echo "run.sh: building gorilla/websocket" >&2
  (cd "$repository_root/bench/competitors/gorilla" && go build -trimpath -o "$scratch/gorilla" .)
fi
if [ -n "$competitors" ] && wants tungstenite; then
  echo "run.sh: building tokio-tungstenite" >&2
  (cd "$repository_root/bench/competitors/tungstenite" &&
    cargo build --release --locked --quiet --target-dir "$scratch/tungstenite-target")
fi
if [ -n "$competitors" ] && wants ws; then
  echo "run.sh: installing ws" >&2
  cp -R "$repository_root/bench/competitors/ws" "$scratch/ws"
  (cd "$scratch/ws" && npm ci --silent --no-audit --no-fund >/dev/null)
fi

# Whether <variant>, an alternative, serves <input>: each one serves the WebSocket inputs alone,
# and tokio-tungstenite, which has no permessage-deflate, serves no compressed one.
serves_websocket() {  # serves_websocket <variant> <input>
  case "$1" in
    tungstenite) [[ "$2" == websocket-* && "$2" != websocket-deflate-* ]] ;;
    *) [[ "$2" == websocket-* ]] ;;
  esac
}

# The command that starts <variant>, an alternative, into the array `command`.
websocket_server_command() {  # websocket_server_command <variant>
  case "$1" in
    uwebsockets) command=("$scratch/uwebsockets") ;;
    gorilla) command=("$scratch/gorilla") ;;
    tungstenite) command=("$scratch/tungstenite-target/release/colibri-bench-tungstenite") ;;
    ws) command=(node "$scratch/ws/main.js") ;;
  esac
  command+=(--port "$port")
}

# Whether <variant>'s server echoes <messages> messages of <input>, each one whole: the load exits
# 0 for nothing less.
websocket_echoes() {  # websocket_echoes <variant> <input> <messages>
  bash "$scratch/websocket_load.sh" "$2" "$(port_of "$1")" "$3" >/dev/null 2>&1
}

# The machine lines of a WebSocket run, which the report's header holds: the load, each input,
# and each alternative's version.
websocket_machine() {
  echo "websocket load=bench/websocket/load, $(go version 2>/dev/null | cut -d' ' -f3), ${websocket_connections} connections, binary messages"
  if [ -n "$throughput$latency" ]; then
    websocket_rates_machine
  else
    echo "websocket-small-many=${websocket_small_messages} messages of ${websocket_small_len} bytes, ${websocket_small_in_flight} in flight on each connection"
    echo "websocket-large-many=${websocket_large_messages} messages of ${websocket_large_len} bytes, ${websocket_large_in_flight} in flight on each connection"
    echo "websocket-deflate-many=${websocket_deflate_messages} messages of ${websocket_deflate_len} bytes, ${websocket_deflate_in_flight} in flight on each connection, permessage-deflate with no context takeover"
  fi
  [ -n "$competitors" ] || return 0
  if wants uwebsockets; then
    echo "uWebSockets=${uwebsockets_tag}, commit ${uwebsockets_commit:0:8}, $(c++ --version 2>/dev/null | head -1), zlib"
  fi
  if wants gorilla; then
    echo "gorilla/websocket=$(sed -n 's|^require github.com/gorilla/websocket \(.*\)|\1|p' "$repository_root/bench/competitors/gorilla/go.mod"), $(cd "$repository_root/bench/competitors/gorilla" && go version 2>/dev/null | cut -d' ' -f3)"
  fi
  if wants tungstenite; then
    echo "tokio-tungstenite=$(locked tokio-tungstenite tungstenite), tungstenite $(locked tungstenite tungstenite), tokio $(locked tokio tungstenite), $(cd "$repository_root/bench/competitors/tungstenite" && rustc --version 2>/dev/null || echo 'rustc unknown')"
  fi
  if wants ws; then
    echo "ws=$(sed -n 's/.*"ws": "\(.*\)".*/\1/p' "$repository_root/bench/competitors/ws/package.json"), node $(node --version)"
  fi
}
