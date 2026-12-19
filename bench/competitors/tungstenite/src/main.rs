//! tokio-tungstenite, one of the alternatives of `bench/run.sh --websocket` (design §8 step 128):
//! one thread, on the core run.sh pins it to. Each connection is a WebSocket connection whose
//! messages the server sends back, as the echo server of the crate's examples does. The crate
//! reads no request target, so every path is the echo route.
//!
//!   colibri-bench-tungstenite --port <port>

use std::net::{Ipv4Addr, SocketAddr};

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::accept_async;

/// Sends each text and binary message of one connection back, until the peer closes it.
/// tungstenite answers a Ping and a Close itself.
async fn echo(stream: TcpStream) {
    let Ok(mut connection) = accept_async(stream).await else {
        return;
    };
    while let Some(Ok(message)) = connection.next().await {
        if !(message.is_text() || message.is_binary()) {
            continue;
        }
        if connection.send(message).await.is_err() {
            return;
        }
    }
}

/// The port that `--port` names.
fn port() -> u16 {
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--port" {
            return arguments.next().and_then(|value| value.parse().ok()).expect("--port <port>");
        }
    }
    panic!("usage: colibri-bench-tungstenite --port <port>");
}

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("a current-thread runtime");
    runtime.block_on(async {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port()));
        let listener = TcpListener::bind(address).await.expect("the port is free");
        println!("listening on port {}", listener.local_addr().expect("a bound socket").port());
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            // TCP_NODELAY, which colibri's test server sets on each socket too, so the kernel
            // holds no small echo back.
            let _ = stream.set_nodelay(true);
            tokio::spawn(echo(stream));
        }
    });
}
