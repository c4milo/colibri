// ws on Node.js, one of the alternatives of bench/run.sh --websocket (design §8 step 128). A
// WebSocket connection to /echo gets each message back, as the echo server of the library's
// README does. Node runs JavaScript on one thread, on the core run.sh pins it to. The server
// agrees permessage-deflate when a client offers it, with no context takeover on either side, and
// compresses each message whatever its length. zlib runs on the threads of Node's pool, which
// the same core runs.
//
//   node main.js --port <port>
import { WebSocketServer } from 'ws';

const port = Number(process.argv[process.argv.indexOf('--port') + 1]);
if (!Number.isInteger(port)) {
  console.error('usage: node main.js --port <port>');
  process.exit(2);
}

const server = new WebSocketServer({
  host: '127.0.0.1',
  port,
  path: '/echo',
  perMessageDeflate: {
    serverNoContextTakeover: true,
    clientNoContextTakeover: true,
    threshold: 0,
  },
});

server.on('connection', (socket) => {
  socket.on('error', () => socket.terminate());
  socket.on('message', (message, isBinary) => {
    socket.send(message, { binary: isBinary });
  });
});

server.on('listening', () => {
  console.log(`listening on port ${server.address().port}`);
});
