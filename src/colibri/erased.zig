//! The program's router and handler, which `init` takes (decision 156 ruling 5, decision 159).
//! colibri keeps each one as an `*anyopaque` and a function that comptime makes for the program's
//! type, so the type of a `colibri.Server` or a `colibri.Client` does not name the program's
//! types. The root exports none of these names.
const std = @import("std");
const assert = std.debug.assert;
const server = @import("server");
const client = @import("client");

/// The router and the context of a server whose engine is `Engine`.
pub fn Router(comptime Engine: type) type {
    return struct {
        const Self = @This();

        router: *anyopaque,
        context: *anyopaque,
        handle_fn: *const fn (router: *anyopaque, context: *anyopaque, engine: *Engine, reported: *const server.Event) server.Handled,
        wake_fn: *const fn (router: *anyopaque, engine: *Engine, handle: server.RequestHandle) bool,

        /// Keeps `router`, a pointer to the program's `server.Router`, and `context`, a pointer to
        /// the context that the router's functions take.
        pub fn init(router: anytype, context: anytype) Self {
            const RouterType = @typeInfo(@TypeOf(router)).pointer.child;
            const Context = @typeInfo(@TypeOf(context)).pointer.child;
            const Calls = struct {
                fn handle(erased_router: *anyopaque, erased_context: *anyopaque, engine: *Engine, reported: *const server.Event) server.Handled {
                    const typed: *RouterType = @ptrCast(@alignCast(erased_router));
                    const typed_context: *Context = @ptrCast(@alignCast(erased_context));
                    return typed.handle(typed_context, engine, reported);
                }
                fn wake(erased_router: *anyopaque, engine: *Engine, handle_of: server.RequestHandle) bool {
                    const typed: *RouterType = @ptrCast(@alignCast(erased_router));
                    return typed.wake(engine, handle_of);
                }
            };
            return .{
                .router = @ptrCast(router),
                .context = @ptrCast(context),
                .handle_fn = Calls.handle,
                .wake_fn = Calls.wake,
            };
        }

        /// Hands one event to the router, which writes the response or hands the event back.
        pub fn handle(self: Self, engine: *Engine, reported: *const server.Event) server.Handled {
            return self.handle_fn(self.router, self.context, engine, reported);
        }

        /// Asks the router to wake a request, and returns whether it is open.
        pub fn wake(self: Self, engine: *Engine, handle_of: server.RequestHandle) bool {
            return self.wake_fn(self.router, engine, handle_of);
        }
    };
}

/// A function that calls one function of the program's handler with its argument.
fn HandlerCall(comptime Client: type, comptime Argument: type) type {
    return *const fn (handler: *anyopaque, running: *Client, argument: Argument) void;
}

/// The function that calls `name` of the handler `Program`, or null for a handler that does not declare it.
fn handler_call(comptime Client: type, comptime Program: type, comptime name: []const u8, comptime Argument: type) ?HandlerCall(Client, Argument) {
    if (!@hasDecl(Program, name)) return null;
    const Call = struct {
        fn run(erased_handler: *anyopaque, running: *Client, argument: Argument) void {
            const typed: *Program = @ptrCast(@alignCast(erased_handler));
            @field(Program, name)(typed, running, argument);
        }
    };
    return Call.run;
}

/// The handler of a client of type `Client`: a pointer to the program's struct, or none for a
/// client that only fetches. The struct declares `on_finished` and may declare `on_connected`. It
/// declares `on_body` for a response whose body comes in pieces, `on_body_taken` for a request whose
/// body goes in pieces, and may declare `on_headers` (decision 208).
pub fn Handler(comptime Client: type) type {
    return struct {
        const Self = @This();

        handler: ?*anyopaque,
        finished_fn: ?HandlerCall(Client, client.Finished),
        connected_fn: ?HandlerCall(Client, client.Connected),
        headers_fn: ?HandlerCall(Client, client.RequestId),
        body_fn: ?HandlerCall(Client, client.Event.Piece),
        body_taken_fn: ?HandlerCall(Client, client.RequestId),

        pub const none: Self = .{ .handler = null, .finished_fn = null, .connected_fn = null, .headers_fn = null, .body_fn = null, .body_taken_fn = null };

        /// Keeps `handler`, a pointer to the program's struct, or null.
        pub fn init(handler: anytype) Self {
            return if (@TypeOf(handler) == @TypeOf(null)) none else keep(Client, handler);
        }

        /// Halts when the program's struct lacks the function that a body in pieces needs (`require`).
        pub fn require_streamed(self: Self, streamed: client.Streamed) void {
            require(!streamed.request or self.body_taken_fn != null, "a request with streamed.request needs a handler that declares on_body_taken");
            require(!streamed.response or self.body_fn != null, "a request with streamed.response needs a handler that declares on_body");
        }

        /// Hands the program an exchange that ended. A client with no handler drops it. Returns
        /// whether the program's function ran.
        pub fn on_finished(self: Self, running: *Client, ended: client.Finished) bool {
            const call = self.finished_fn orelse return false;
            call(self.handler.?, running, ended);
            return true;
        }

        /// Hands the program the connection that takes the exchanges, when its struct declares
        /// `on_connected`. Returns whether the program's function ran.
        pub fn on_connected(self: Self, running: *Client, taken: client.Connected) bool {
            const call = self.connected_fn orelse return false;
            assert(self.finished_fn != null);
            call(self.handler.?, running, taken);
            return true;
        }

        /// Hands the program the exchange whose response's status and headers arrived, when its struct
        /// declares `on_headers`. Returns whether the program's function ran.
        pub fn on_headers(self: Self, running: *Client, id: client.RequestId) bool {
            const call = self.headers_fn orelse return false;
            call(self.handler.?, running, id);
            return true;
        }

        /// Hands the program a piece of a response, which `Client.request` checked the function for.
        pub fn on_body(self: Self, running: *Client, piece: client.Event.Piece) void {
            self.body_fn.?(self.handler.?, running, piece);
        }

        /// Gives the program the memory of its request's piece back, which `Client.request` checked
        /// the function for.
        pub fn on_body_taken(self: Self, running: *Client, id: client.RequestId) void {
            self.body_taken_fn.?(self.handler.?, running, id);
        }
    };
}

/// Keeps `handler`, a pointer to the program's struct, with the functions that it declares.
fn keep(comptime Client: type, handler: anytype) Handler(Client) {
    const Program = @typeInfo(@TypeOf(handler)).pointer.child;
    if (!@hasDecl(Program, "on_finished")) {
        @compileError("colibri: a client's handler declares on_finished (decision 156 ruling 5)");
    }
    return .{
        .handler = @ptrCast(handler),
        .finished_fn = handler_call(Client, Program, "on_finished", client.Finished),
        .connected_fn = handler_call(Client, Program, "on_connected", client.Connected),
        .headers_fn = handler_call(Client, Program, "on_headers", client.RequestId),
        .body_fn = handler_call(Client, Program, "on_body", client.Event.Piece),
        .body_taken_fn = handler_call(Client, Program, "on_body_taken", client.RequestId),
    };
}

/// Halts when a request needs a function that the program's struct lacks. Nothing would then tell the
/// program of a piece, so the exchange could never finish (decision 208).
fn require(declared: bool, comptime message: []const u8) void {
    if (!declared) @panic("colibri: " ++ message ++ " (decision 208)");
}
