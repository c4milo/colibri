//! One WebSocket connection after its opening handshake (RFC 6455 §5 to §7), with
//! permessage-deflate when the handshake agreed it (RFC 7692).
//!
//! The connection does no I/O. `receive` reads the bytes the caller's transport read, and
//! returns at most one event: a message's start, bytes of it, its end, a Ping, a Pong or the
//! peer's Close. Each write call writes one frame into the caller's buffer. After a Ping the
//! connection holds an unsent Pong, and after the peer's Close an unsent Close, which
//! `write_pending` writes.
//!
//! A peer's bytes that break a rule fail the connection (RFC 6455 §7.1.7): `receive` returns
//! `error.ConnectionFailed`, `failure` names the rule, `write_pending` writes the Close frame
//! with that rule's status code, and the caller then closes the transport.
const std = @import("std");
const assert = std.debug.assert;
const utf8 = @import("stdx").unicode.utf8;
const constants = @import("../constants.zig");
const frame = @import("../frame/frame.zig");
const deflate = @import("../deflate.zig");
const deflate_offer = @import("../deflate_offer.zig");
const connection_message = @import("connection_message.zig");
const connection_receive = @import("connection_receive.zig");
const connection_send = @import("connection_send.zig");

const protocol = constants.protocol;

/// Which end of the connection this side is. A client masks each frame it sends, and a server
/// masks none (RFC 6455 §5.1).
pub const Role = enum { client, server };

/// What a data message holds (RFC 6455 §5.6): UTF-8 text, or bytes.
pub const Kind = enum { text, binary };

/// The status code of a Close frame (RFC 6455 §7.4.1). A code that this type does not name is
/// one of the registered or private ones (§7.4.2).
pub const CloseCode = enum(u16) {
    normal = 1000,
    going_away = 1001,
    protocol_error = 1002,
    unsupported_data = 1003,
    invalid_payload = 1007,
    policy_violation = 1008,
    message_too_big = 1009,
    mandatory_extension = 1010,
    internal_error = 1011,
    _,

    /// Whether a Close frame may carry the code (RFC 6455 §7.4.1, §7.4.2): one of 1000 to 4999,
    /// and none of the three that an endpoint reports and never sends.
    pub fn is_sendable(code: CloseCode) bool {
        const number = @intFromEnum(code);
        if (number < protocol.close_code_min or number > protocol.close_code_max) return false;
        return switch (number) {
            protocol.close_code_no_status, protocol.close_code_abnormal, protocol.close_code_tls_handshake => false,
            else => true,
        };
    }
};

/// The body of a Close frame (RFC 6455 §5.5.1): a status code, and a reason in UTF-8.
pub const Close = struct {
    /// Null for a Close frame with no body.
    code: ?CloseCode = null,
    reason: []const u8 = "",
};

pub const Connection = struct {
    // Each field is colibri's but `failure`, which a program reads.
    role: Role,
    message_len_max: u64,
    agreed: ?deflate_offer.Agreed,
    decoders: ?deflate.Storage,
    cpu_features: deflate.CpuFeatures,

    /// Where `receive` stands.
    phase: connection_receive.Phase,
    /// The data frame whose payload is being read.
    frame_left: u64,
    frame_offset: u64,
    frame_key: ?frame.MaskKey,
    frame_fin: bool,
    /// The message being read, with the bytes of it that were given and, for a compressed one,
    /// the payload bytes that its frames' headers stated.
    reading: ?Kind,
    reading_compressed: bool,
    reading_len: u64,
    reading_compressed_len: u64,
    text: utf8.Validator,
    inflating: deflate.Inflating,

    /// The peer's Close frame arrived, and this side's left (RFC 6455 §7.1.2, §7.1.3).
    close_received: bool,
    close_sent: bool,
    /// The Close frame this side has not sent, with its status code: the answer to the peer's
    /// Close, or the report of a failure.
    close_unsent: bool,
    close_unsent_code: ?CloseCode,
    /// The Pong this side has not sent, with the payload of the last Ping (RFC 6455 §5.5.3).
    pong_unsent: bool,
    pong_len: u8,
    pong: [protocol.control_payload_len_max]u8,
    /// The payload of the control frame that `receive_into` read last, which its event names.
    control: [protocol.control_payload_len_max]u8,
    /// Why the connection failed, or null.
    failure: ?Failure,

    /// The message being written, and whether a frame of it left.
    sending: ?Kind,
    sending_compressed: bool,
    sending_started: bool,
    deflating: deflate.Deflating,

    /// What a connection is built from. Every value is the caller's.
    pub const Options = struct {
        role: Role,
        /// The most bytes of one message `receive` gives, after decompression (RFC 6455 §10.4).
        /// A compressed message's frames hold this many payload bytes and zlib's margin for
        /// bytes that do not compress, at most. A longer message fails the connection with
        /// `MessageTooBig`.
        message_len_max: u64 = constants.limits.message_len_default,
        /// permessage-deflate as the handshake agreed it: `deflate.accept`'s answer at a
        /// server, and `deflate.read_response`'s at a client. With null, the connection reads
        /// and writes no compressed message.
        deflate: ?deflate_offer.Agreed = null,
        /// The decoders of compressed messages, in a pool the caller places and may share among
        /// connections. A connection with an agreed extension needs it.
        decoders: ?deflate.Storage = null,
        /// The CPU features each coder and the UTF-8 check run on (decision 169): the
        /// program's, which it detects once. The field has no default.
        cpu_features: deflate.CpuFeatures,
    };

    /// The connection failed. `failure` names why.
    pub const Error = error{ConnectionFailed};

    /// Why a connection failed: a rule of RFC 6455 or RFC 7692 that the peer's bytes broke.
    pub const Failure = frame.ReadError || deflate.Error || error{
        /// RSV2 or RSV3 set, or RSV1 with no extension agreed (RFC 6455 §5.2).
        ReservedBitSet,
        /// RSV1 on a control frame or on a continuation frame (RFC 7692 §6.1).
        CompressedBitMisplaced,
        /// A server read a frame with no mask (RFC 6455 §5.1).
        FrameUnmasked,
        /// A client read a masked frame (RFC 6455 §5.1).
        FrameMasked,
        /// A continuation frame with no message to continue (RFC 6455 §5.4).
        ContinuationUnexpected,
        /// A text or binary frame inside a fragmented message (RFC 6455 §5.4).
        MessageInterleaved,
        /// A Close frame with a body of one byte (RFC 6455 §5.5.1).
        CloseBodyInvalid,
        /// A Close frame with a status code that no endpoint sends (RFC 6455 §7.4).
        CloseCodeInvalid,
        /// A text message, or a Close frame's reason, that is not UTF-8 (RFC 6455 §8.1).
        TextInvalid,
        /// A message of more than `message_len_max` bytes, or a compressed message whose frames
        /// hold more payload bytes than `message_len_max` and zlib's margin (RFC 6455 §10.4).
        MessageTooBig,
    };

    pub const Event = union(enum) {
        /// A data message starts. Its bytes follow in `data` events, and `end` ends it.
        message: Kind,
        /// Bytes of the message. `receive` gives a slice of the caller's input, unmasked in
        /// place, or of the `decoded` buffer for a compressed message. `receive_into` gives
        /// the first bytes of its output. Valid until the next call.
        data: []const u8,
        /// The message ended.
        end,
        /// A Ping, with its payload. The connection then holds an unsent Pong. `receive` gives a
        /// control frame's payload in the caller's input, and `receive_into` in memory of the
        /// connection. Valid until the next call.
        ping: []const u8,
        /// A Pong, with its payload.
        pong: []const u8,
        /// The peer's Close frame. The connection then holds the unsent Close that answers it,
        /// and reads nothing after it.
        close: Close,
    };

    /// What `receive` returns: the bytes of `input` it read, and the event they made, if any.
    pub const Received = struct {
        consumed: usize,
        event: ?Event,
    };

    /// A message that one frame holds whole, which `peek_message` finds. A program reads its
    /// `kind`, its `len` and its `frame_len`.
    pub const Message = connection_message.Message;

    pub const SendError = error{
        /// The output holds less than the frame's header and one byte of its payload, or less
        /// than a whole control frame.
        NoSpaceLeft,
        /// This side sent its Close frame, the peer's arrived, or the connection failed (RFC
        /// 6455 §5.5.1).
        Closing,
        /// A message is being written, and this call names another kind or another coding (RFC
        /// 6455 §5.4).
        MessageInProgress,
        /// A control frame's payload of more than 125 bytes (RFC 6455 §5.5).
        PayloadTooLong,
        /// A status code that a Close frame may not carry, or a reason with no code (RFC 6455
        /// §7.4).
        CloseCodeInvalid,
        /// A Close frame's reason that is not UTF-8 (RFC 6455 §5.5.1).
        ReasonInvalid,
        /// A compressed message on a connection that agreed no extension (RFC 7692 §5).
        ExtensionNotAgreed,
    };

    /// What a data write names.
    pub const Data = connection_send.Data;
    /// What a data write did.
    pub const Sent = connection_send.Sent;

    /// What the transport's close meant (RFC 6455 §7.1.4).
    pub const Closed = struct {
        /// Both Close frames passed, so the connection closed cleanly.
        clean: bool,
    };

    pub fn init(connection: *Connection, options: Options) void {
        // An agreed extension reads compressed messages, which take a decoder.
        assert(options.deflate == null or options.decoders != null);
        connection.role = options.role;
        connection.message_len_max = options.message_len_max;
        connection.agreed = options.deflate;
        connection.decoders = options.decoders;
        connection.cpu_features = options.cpu_features;
        connection.phase = .header;
        connection.frame_left = 0;
        connection.frame_offset = 0;
        connection.frame_key = null;
        connection.frame_fin = false;
        connection.reading = null;
        connection.reading_compressed = false;
        connection.reading_len = 0;
        connection.reading_compressed_len = 0;
        connection.text = .{};
        connection.inflating = .{};
        connection.close_received = false;
        connection.close_sent = false;
        connection.close_unsent = false;
        connection.close_unsent_code = null;
        connection.pong_unsent = false;
        connection.pong_len = 0;
        connection.failure = null;
        connection.sending = null;
        connection.sending_compressed = false;
        connection.sending_started = false;
        connection.deflating = .{};
        assert(connection.phase == .header and connection.failure == null);
    }

    /// Reads at most one event from the start of `input`. A masked payload is unmasked in
    /// place, so the caller presents again only the bytes that the call did not consume. A
    /// compressed message's bytes are decompressed into `decoded`, and wait while it is empty.
    ///
    /// A frame's header, and a control frame whole, are read only once all their bytes are in
    /// `input`: `constants.protocol.frame_header_len_max` and 125 more at most.
    pub fn receive(connection: *Connection, input: []u8, decoded: []u8) Error!Received {
        return connection_receive.receive(connection, true, input, decoded);
    }

    /// Reads at most one event from the start of `input`, as `receive` does, and writes no byte
    /// of `input` (design §8 step 132). A message's bytes go to the start of `output`, which
    /// shares no byte with `input`: a payload is unmasked there in the pass that copies it,
    /// and a compressed message is decompressed there. So a caller reads the bytes its
    /// transport gave where they are, and a message's bytes go where the caller keeps them.
    ///
    /// A `data` event holds as many bytes as `output` does, at most, and a message's bytes
    /// wait while `output` is empty. A control frame's payload is in memory of the connection,
    /// so the call reads one whatever `output` holds.
    pub fn receive_into(connection: *Connection, input: []const u8, output: []u8) Error!Received {
        return connection_receive.receive(connection, false, input, output);
    }

    /// The bytes of the message being read, once a header stated them (RFC 6455 §5.2): from the
    /// `message` event of a message of one frame, and from the last frame of a message in
    /// fragments. Null between two messages, before the last frame, and for a compressed
    /// message, whose header states the compressed bytes (RFC 7692 §6). Null too once the
    /// connection reads no more: after a failure, the peer's Close frame, or the transport's
    /// close. A caller that learns the length at the `message` event places the message's
    /// bytes where a frame of its own holds them.
    pub fn message_len(connection: *const Connection) ?u64 {
        // RFC 6455 §7.1.7, §1.4: a failed connection reads nothing more, and neither does one
        // whose peer's Close frame arrived, so the message it was reading has no length.
        if (connection.failure != null or connection.close_received) return null;
        if (connection.reading == null or connection.reading_compressed or !connection.frame_fin) return null;
        return connection.reading_len + connection.frame_left;
    }

    /// The message at the start of `input`, when one frame holds it whole there (design §8 step
    /// 132): a text or a binary frame with FIN and no reserved bit, between two messages, with
    /// each byte of its payload in `input`. The call changes nothing, so the caller learns the
    /// message's length before it chooses where the bytes go, and `take_message` reads them.
    ///
    /// Null says that `receive_into` reads the input: for a fragment, a control frame, a
    /// compressed message, a frame whose bytes have not all arrived, and a header that breaks
    /// a rule, which fails the connection there.
    pub fn peek_message(connection: *const Connection, input: []const u8) ?Message {
        return connection_message.peek(connection, input);
    }

    /// Reads the message that `peek_message` found at the start of `input`: its bytes go to
    /// `output`, which holds `message.len` bytes and shares none with `input`, unmasked in the
    /// pass that copies them. The call stands for the `message`, `data` and `end` events of
    /// `receive_into`, and reads `message.frame_len` bytes of `input`. A text message that is
    /// not UTF-8 fails the connection (RFC 6455 §8.1).
    pub fn take_message(connection: *Connection, input: []const u8, message: Message, output: []u8) Error!void {
        return connection_message.take(connection, input, message, output);
    }

    /// Writes one frame of a data message: as many bytes of `payload` as `output` holds. The
    /// caller presents the bytes the call did not consume again, in a call for the same
    /// message, until `Sent.ended`. A call may consume the whole payload and not end the
    /// message, since an encoder holds bytes: the caller then calls with no payload.
    ///
    /// The bytes of a text message are the caller's UTF-8 (RFC 6455 §5.6): the call does not
    /// read them, and the peer fails the connection at bytes that are not.
    pub fn write_data(connection: *Connection, output: []u8, payload: []const u8, data: Data) SendError!Sent {
        return connection_send.write_data(connection, output, payload, data);
    }

    /// Writes the header of one frame of a data message, for `payload_len` bytes that the
    /// caller places after it (design §8 step 132). It holds the frame to the rules `write_data`
    /// does, and returns the header's bytes. The frame ends the message when `data.last` is
    /// set. `data.encoder` is null: `write_data` writes a compressed frame. A client masks the
    /// payload it places with `frame.mask` and `data.mask_key` (RFC 6455 §5.3).
    ///
    /// The function is inline: a caller names most of `data` as constants, and the call then
    /// writes a short frame's two bytes in a few instructions.
    pub inline fn write_data_header(connection: *Connection, output: []u8, payload_len: u64, data: Data) SendError!usize {
        return connection_send.write_data_header(connection, output, payload_len, data);
    }

    /// Writes a Ping with `payload` (RFC 6455 §5.5.2). `mask_key` is a client's, as in `Data`.
    pub fn write_ping(connection: *Connection, output: []u8, payload: []const u8, mask_key: ?frame.MaskKey) SendError!usize {
        return connection_send.write_control(connection, output, .ping, payload, mask_key);
    }

    /// Writes a Pong with `payload`, which no Ping asked for (RFC 6455 §5.5.3).
    pub fn write_pong(connection: *Connection, output: []u8, payload: []const u8, mask_key: ?frame.MaskKey) SendError!usize {
        return connection_send.write_control(connection, output, .pong, payload, mask_key);
    }

    /// Writes this side's Close frame (RFC 6455 §7.1.2). The connection writes no data frame
    /// after it, and a message that was being written stays cut.
    pub fn write_close(connection: *Connection, output: []u8, close: Close, mask_key: ?frame.MaskKey) SendError!usize {
        return connection_send.write_close(connection, output, close, mask_key);
    }

    /// Whether the connection holds a frame of its own that it has not sent: the Pong of the
    /// last Ping, or a Close frame. `write_pending` writes it.
    pub fn has_unsent_frames(connection: *const Connection) bool {
        return connection.pong_unsent or connection.close_unsent;
    }

    /// Writes one unsent frame: the Pong of the last Ping, or the Close that answers the
    /// peer's or reports a failure. It returns 0 when no frame waits unsent, or
    /// when `output` does not hold the frame.
    pub fn write_pending(connection: *Connection, output: []u8, mask_key: ?frame.MaskKey) usize {
        return connection_send.write_pending(connection, output, mask_key);
    }

    /// Whether both Close frames passed (RFC 6455 §7.1.4). A server then closes the transport,
    /// and a client waits for the server to close it (§7.1.1).
    pub fn closed(connection: *const Connection) bool {
        return connection.close_sent and connection.close_received;
    }

    /// The transport closed. The connection gives its decoder back, and reads and writes
    /// nothing more.
    pub fn transport_closed(connection: *Connection) Closed {
        connection.inflating.release(connection.decoders);
        connection.deflating.reset();
        connection.pong_unsent = false;
        connection.close_unsent = false;
        const clean = connection.closed();
        // The Close frames may no longer pass: the connection is as one that sent its own.
        connection.close_sent = true;
        connection.close_received = true;
        return .{ .clean = clean };
    }
};
