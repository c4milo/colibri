//! The engine's calls that a `Response` makes, without the engine's type (design §8 step 25.2).
//! Split out of `response_internal.zig` for length; the root exports none of it.
const http = @import("http");
const event = @import("../event.zig");
const connection_errors = @import("../connection/connection_errors.zig");

/// The engine's three calls that write a response, without its type, so one `Response`
/// serves every `Engine`, the two the ring of its body reads (design §8 step 46): the bytes the
/// engine still reads in place, and the wait for their release, and the request's timer. The
/// last two place content where a TCP connection's next bytes go (decision 195).
pub const Sink = struct {
    context: *anyopaque,
    respond: *const fn (context: *anyopaque, id: event.RequestId, response: event.ResponseHeader) connection_errors.SendError!void,
    write_body: *const fn (context: *anyopaque, id: event.RequestId, body: event.ResponseBody) connection_errors.SendError!usize,
    write_trailers: *const fn (context: *anyopaque, id: event.RequestId, headers: []const http.Field) connection_errors.SendError!void,
    held_len: *const fn (context: *anyopaque, id: event.RequestId) usize,
    wait_release: *const fn (context: *anyopaque, id: event.RequestId) void,
    set_timer: *const fn (context: *anyopaque, id: event.RequestId, after_ns: ?u64) void,
    place_body: *const fn (context: *anyopaque, id: event.RequestId, len: usize) ?[]u8,
    placed_body: *const fn (context: *anyopaque, id: event.RequestId, len: usize) connection_errors.SendError!void,

    /// The sink of `engine`, an `*Engine(capacity)`.
    pub fn init(comptime Engine: type, engine: *Engine) Sink {
        const calls = struct {
            fn respond(context: *anyopaque, id: event.RequestId, response: event.ResponseHeader) connection_errors.SendError!void {
                return engine_of(Engine, context).respond(id, response);
            }
            fn write_body(context: *anyopaque, id: event.RequestId, body: event.ResponseBody) connection_errors.SendError!usize {
                return engine_of(Engine, context).write_body(id, body);
            }
            fn write_trailers(context: *anyopaque, id: event.RequestId, headers: []const http.Field) connection_errors.SendError!void {
                return engine_of(Engine, context).write_trailers(id, headers);
            }
            // `Engine` has no call for these two: its state answers. A test's engine answers
            // itself, or copies each write and holds none, and may keep no timer (decision 192).
            fn held_len(context: *anyopaque, id: event.RequestId) usize {
                const held_by = engine_of(Engine, context);
                if (comptime @hasField(Engine, "state")) return held_by.state.held_len(id);
                if (comptime @hasDecl(Engine, "held_len")) return held_by.held_len(id);
                return 0;
            }
            fn wait_release(context: *anyopaque, id: event.RequestId) void {
                const held_by = engine_of(Engine, context);
                if (comptime @hasField(Engine, "state")) return held_by.state.wait_release(id);
                if (comptime @hasDecl(Engine, "wait_release")) return held_by.wait_release(id);
            }
            fn set_timer(context: *anyopaque, id: event.RequestId, after_ns: ?u64) void {
                if (comptime @hasDecl(Engine, "set_timer")) engine_of(Engine, context).set_timer(id, after_ns) catch {};
            }
        };
        return .{
            .context = engine,
            .respond = calls.respond,
            .write_body = calls.write_body,
            .write_trailers = calls.write_trailers,
            .held_len = calls.held_len,
            .wait_release = calls.wait_release,
            .set_timer = calls.set_timer,
            .place_body = Placing(Engine).place_body,
            .placed_body = Placing(Engine).placed_body,
        };
    }
};

/// The two calls of the sink that place content, for `Engine` (decision 195). `Engine` has no
/// call for them: its state answers. A test's engine may answer itself, and one that does not
/// gives no space, so each byte goes through `write_body`.
fn Placing(comptime Engine: type) type {
    return struct {
        fn place_body(context: *anyopaque, id: event.RequestId, len: usize) ?[]u8 {
            const held_by = engine_of(Engine, context);
            if (comptime @hasField(Engine, "state")) return held_by.state.place_body(id, len);
            if (comptime @hasDecl(Engine, "place_body")) return held_by.place_body(id, len);
            return null;
        }
        fn placed_body(context: *anyopaque, id: event.RequestId, len: usize) connection_errors.SendError!void {
            const held_by = engine_of(Engine, context);
            if (comptime @hasField(Engine, "state")) return held_by.state.placed_body(id, len);
            if (comptime @hasDecl(Engine, "placed_body")) return held_by.placed_body(id, len);
            // RFC 9110 §3.4: an engine that gave no space holds no request to count bytes for.
            return error.RequestUnknown;
        }
    };
}

fn engine_of(comptime Engine: type, context: *anyopaque) *Engine {
    return @ptrCast(@alignCast(context));
}
