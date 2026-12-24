//! The tables of `zig build router-check` (build/router_check.zig, decision 122). The build option
//! `case` names one declaration of `tables`, and the `comptime` block below builds that table
//! alone. Zig analyses only the declaration that the block names, so the other tables do not
//! change the result.
//!
//! The table `accepted` must compile. Each other table must fail to compile, with the refusal of
//! its name. In a refused table the first entry is valid, so the message must name route 1.
const std = @import("std");
const server = @import("server");
const http = @import("http");
const case = @import("router_case").case;

/// A valid entry, which each refused table holds first.
const valid = .{ .get, "/", route };

const tables = struct {
    /// Each kind of method and pattern that a table accepts at design §8 step 21e.6: an enum
    /// literal, a value of `http.method.Standard`, a token, the root, literal segments,
    /// parameters and the wildcard. One route names its `.path` and its `.query` (decision 163),
    /// and one is a stream with each of its callbacks (decision 163 ruling 6).
    pub const accepted = .{
        .{ .get, "/", route },
        .{ http.method.Standard.put, "/users/me", route },
        .{ "PATCH", "/users/me", route },
        .{ .delete, "/a.b/~c/d@e:f", route },
        .{ .get, "/files/:name/parts/:part_2", route },
        .{ .put, "/files/:name", route },
        .{ .get, "/static/*", route },
        .{ .get, "/users/:id", route, .{ .path = handlers.Id, .query = http.QueryParameters } },
        .{ .post, "/streams", handlers.Stream },
        // Decision 180: a stream route with `.form` and both of its callbacks.
        .{ .post, "/uploads", handlers.Upload, .{ .form = handlers.Caption } },
    };
    pub const pattern_not_absolute = .{ valid, .{ .get, "users", route } };
    pub const segment_empty = .{ valid, .{ .get, "/a//b", route } };
    pub const segment_dot = .{ valid, .{ .get, "/a/./b", route } };
    pub const segment_encoded = .{ valid, .{ .get, "/caf%C3%A9", route } };
    pub const octet_outside_path = .{ valid, .{ .get, "/a b", route } };
    pub const parameter_unnamed = .{ valid, .{ .get, "/users/:", route } };
    pub const parameter_name_invalid = .{ valid, .{ .get, "/:user-id", route } };
    pub const parameter_repeated = .{ valid, .{ .get, "/:id/posts/:id", route } };
    pub const parameters_too_many = .{ valid, .{ .get, "/:a/:b/:c/:d/:e/:f/:g/:h/:i", route } };
    pub const wildcard_not_last = .{ valid, .{ .get, "/files/*/meta", route } };
    pub const method_unknown = .{ valid, .{ .gte, "/a", route } };
    pub const method_not_token = .{ valid, .{ "GET ", "/a", route } };
    pub const method_standard_as_token = .{ valid, .{ "GET", "/a", route } };
    pub const method_connect = .{ valid, .{ .connect, "/a", route } };
    pub const method_type = .{ valid, .{ 42, "/a", route } };
    pub const table_empty = .{};
    pub const entry_shape = .{ valid, .{ .get, "/a" } };
    pub const route_repeated = .{ .{ .get, "/a", route }, .{ .get, "/a", route } };
    /// A token one byte longer than `core.constants.limits.field_value_len_max`.
    pub const allow_too_long = .{ valid, .{ "A" ** (http.core.constants.limits.field_value_len_max + 1), "/a", route } };
    /// Eleven methods: RFC 9110's seven that a route may name, and four tokens. The eleventh is one
    /// past `route_methods_max` (decision 128 ruling 3).
    pub const methods_too_many = .{
        .{ .get, "/a", route },    .{ .head, "/a", route },    .{ .post, "/a", route },  .{ .put, "/a", route },
        .{ .delete, "/a", route }, .{ .options, "/a", route }, .{ .trace, "/a", route }, .{ "PATCH", "/a", route },
        .{ "A", "/a", route },     .{ "B", "/a", route },      .{ "C", "/a", route },
    };
    /// The owner's example 8 of decision 122 ruling 12.
    pub const route_unreachable = .{ .{ .get, "/a/:x", route }, .{ .get, "/a/*", route }, .{ .get, "/a/:x/*", route } };
    // The refusals of a route's handler (decision 127 ruling 3, design §8 step 25.4).
    pub const handler_type = .{ valid, .{ .get, "/a", 42 } };
    pub const handler_type_not_struct = .{ valid, .{ .get, "/a", u8 } };
    pub const on_request_missing = .{ valid, .{ .get, "/a", struct {} } };
    pub const parameters_count = .{ valid, .{ .get, "/a", handlers.three } };
    pub const context_parameter = .{ valid, .{ .get, "/a", handlers.context } };
    pub const request_context_parameter = .{ valid, .{ .get, "/a", handlers.request_context } };
    pub const state_parameter = .{ valid, .{ .get, "/a", handlers.Stated } };
    pub const request_parameter = .{ valid, .{ .get, "/a", handlers.request } };
    // Decision 163 ruling 3: the path and the query are the route's options `.path` and `.query`.
    pub const path_parameter = .{ valid, .{ .get, "/a", route, .{ .path = u8 } } };
    pub const path_fields_differ = .{ valid, .{ .get, "/a/:id", route, .{ .path = handlers.Named } } };
    pub const path_field_type = .{ valid, .{ .get, "/a/:id", route, .{ .path = handlers.IdNumber } } };
    pub const path_field_extra = .{ valid, .{ .get, "/a/:id", route, .{ .path = handlers.IdNamed } } };
    pub const query_parameter = .{ valid, .{ .get, "/a", route, .{ .query = handlers.Count } } };
    // An option that names no type gets the router's message, not the compiler's own.
    pub const path_not_type = .{ valid, .{ .get, "/a", route, .{ .path = 42 } } };
    pub const query_not_type = .{ valid, .{ .get, "/a", route, .{ .query = "id" } } };
    pub const response_parameter = .{ valid, .{ .get, "/a", handlers.response } };
    pub const return_type = .{ valid, .{ .get, "/a", handlers.returns } };
    pub const on_data_parameters = .{ valid, .{ .post, "/a", handlers.Data } };
    pub const next_parameters = .{ valid, .{ .get, "/a", handlers.Next } };
    pub const on_timer_parameters = .{ valid, .{ .get, "/a", handlers.Timer } };
    // Decision 163 ruling 6: a stream route declares `on_data` and `next` in place of `on_body`
    // and `on_writable`.
    pub const stream_callbacks = .{ valid, .{ .post, "/a", handlers.Body } };
    pub const stream_callbacks_writable = .{ valid, .{ .get, "/a", handlers.Writable } };
    pub const on_finished_parameters = .{ valid, .{ .get, "/a", handlers.Finished } };
    pub const finished_returns = .{ valid, .{ .get, "/a", handlers.FinishedReturns } };
    pub const state_defaults = .{ valid, .{ .get, "/a", handlers.Defaults } };
    pub const state_not_struct = .{ valid, .{ .get, "/a", handlers.NotStruct } };
    pub const option_unknown = .{ valid, .{ .get, "/a", route, .{ .streaming = true } } };
    pub const option_not_struct = .{ valid, .{ .get, "/a", route, 7 } };
    // Decision 163 ruling 4: the option `whole_body` went. A function route gets the whole body.
    pub const whole_body_gone = .{ valid, .{ .post, "/a", route, .{ .whole_body = true } } };
    // Decision 180: a route's `.form`, and the callbacks of a stream route with one.
    pub const form_parameter = .{ valid, .{ .post, "/a", route, .{ .form = handlers.Count } } };
    pub const form_not_type = .{ valid, .{ .post, "/a", route, .{ .form = "caption" } } };
    pub const form_on_data = .{ valid, .{ .post, "/a", handlers.Stream, .{ .form = handlers.Caption } } };
    pub const form_callbacks = .{ valid, .{ .post, "/a", handlers.Upload } };
    pub const on_file_parameters = .{ valid, .{ .post, "/a", handlers.FileBytes, .{ .form = handlers.Caption } } };
    pub const on_form_parameters = .{ valid, .{ .post, "/a", handlers.FormRequest, .{ .form = handlers.Caption } } };
    pub const form_header = .{ valid, .{ .post, "/a", route, .{ .form = handlers.Caption } } };
    pub const form_wrap_body = .{ valid, .{ .post, "/a", handlers.Upload, .{ .form = handlers.Caption, .middleware = .{handlers.Unwrapped} } } };
    pub const middleware_type = .{ valid, .{ .get, "/a", route, .{ .middleware = .{42} } } };
    pub const middleware_on_request = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.NoNext} } } };
    // The refusals of a route table as a whole: each case holds a whole route table.
    pub const table_middleware_hooks = .{ .whole_table = .{ .error_handler = on_error, .middleware = .{struct {}}, .routes = .{valid} } };
    pub const middleware_on_finished = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.FinishedLate} } } };
    pub const middleware_on_finished_parameters = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.FinishedParameters} } } };
    pub const middleware_on_request_parameters = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.RequestParameters} } } };
    pub const middleware_state_defaults = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.WrapDefaults} } } };
    pub const middleware_wrap_body = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.WrapBody} } } };
    pub const middleware_wrap_response = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.WrapResponse} } } };
    pub const middleware_finish_response = .{ valid, .{ .get, "/a", route, .{ .middleware = .{handlers.FinishAlone} } } };
    pub const route_table_shape = .{ .whole_table = 42 };
    pub const routes_missing = .{ .whole_table = .{ .error_handler = on_error } };
    pub const table_field_unknown = .{ .whole_table = .{ .error_handler = on_error, .routes = .{valid}, .extra = 1 } };
    pub const error_handler_missing = .{ .whole_table = .{ .routes = .{valid} } };
    pub const error_handler_type = .{ .whole_table = .{ .error_handler = route, .routes = .{valid} } };
    pub const values_type = .{ .whole_table = .{ .error_handler = on_error, .Values = handlers.NoDefault, .routes = .{valid} } };
    pub const values_not_struct = .{ .whole_table = .{ .error_handler = on_error, .Values = u8, .routes = .{valid} } };
    pub const trace_type = .{ .whole_table = .{ .error_handler = on_error, .trace = route, .routes = .{valid} } };
};

/// One handler for each refusal of a route's handler, each wrong in one way alone, and the types
/// that the cases name as a route's `.path` or `.query` and as a route table's `Values`.
const handlers = struct {
    const Request = server.Request;
    const Response = server.Response;
    const RequestBodyStream = server.RequestBodyStream;
    const RequestContext = server.RequestContext;
    /// The `.path` of "/users/:id", which the control names.
    const Id = struct { id: []const u8 };
    /// A `.path` whose field is not a parameter of "/a/:id".
    const Named = struct { name: []const u8 };
    /// A `.path` whose field is not a `[]const u8`.
    const IdNumber = struct { id: u8 };
    /// A `.path` with one field more than "/a/:id" has parameters.
    const IdNamed = struct { id: []const u8, name: []const u8 };
    /// A `.query` whose field is not a `[]const u8` or a `?[]const u8`.
    const Count = struct { count: u32 };
    /// The `.form` of the cases of decision 180.
    const Caption = struct { caption: []const u8 };
    /// A `Values` whose field has no default.
    const NoDefault = struct { count: u8 };
    fn three(_: *void, _: *RequestContext, _: *const Request) !void {}
    fn context(_: *u8, _: *RequestContext, _: *const Request, _: *Response) !void {}
    fn request_context(_: *void, _: *u8, _: *const Request, _: *Response) !void {}
    const Stated = struct {
        pub fn on_request(_: *void, _: *RequestContext, _: *u8, _: *const Request, _: *Response) !void {}
    };
    fn request(_: *void, _: *RequestContext, _: Request, _: *Response) !void {}
    fn response(_: *void, _: *RequestContext, _: *const Request, _: *u8) !void {}
    fn returns(_: *void, _: *RequestContext, _: *const Request, _: *Response) u8 {
        return 0;
    }
    fn plain_on_request(_: *void, _: *RequestContext, _: *void, _: *const Request, _: *Response) !void {}
    /// A stream with each callback, which the control holds.
    const Stream = struct {
        pub const State = struct { pieces: u32 = 0 };
        pub fn on_request(_: *void, _: *RequestContext, _: *State, _: *const Request, _: *Response) !void {}
        pub fn on_data(_: *void, _: *RequestContext, state: *State, body: *RequestBodyStream, _: *Response) !void {
            if (body.next()) |_| state.pieces += 1;
        }
        pub fn next(_: *void, _: *RequestContext, _: *State, written: *Response) !void {
            try written.end();
        }
        pub fn on_finished(_: *void, _: *RequestContext, _: *State, _: server.Result) void {}
    };
    /// A stream route with `.form` and both of its callbacks, which the control holds.
    const Upload = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_file(_: *void, _: *RequestContext, _: *void, _: *const server.FormFile, _: *Response) !void {}
        pub fn on_form(_: *void, _: *RequestContext, _: *void, _: *Response) !void {}
    };
    /// An `on_file` that takes the file's bytes in place of the file.
    const FileBytes = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_file(_: *void, _: *RequestContext, _: *void, _: []const u8, _: *Response) !void {}
    };
    /// An `on_form` that takes the request.
    const FormRequest = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_form(_: *void, _: *RequestContext, _: *void, _: *const Request, _: *Response) !void {}
    };
    /// A middleware whose `wrap_body` is valid and wraps nothing.
    const Unwrapped = struct {
        pub fn wrap_body(_: *void, _: *RequestContext, _: *void, _: *const Request, _: *std.Io.Reader) ?*std.Io.Reader {
            return null;
        }
    };
    const Data = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_data(_: *void, _: *RequestContext, _: *void, _: []const u8, _: *Response) !void {}
    };
    const Next = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn next(_: *void, _: *RequestContext, _: *void) !void {}
    };
    const Timer = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_timer(_: *void, _: *RequestContext, _: *void) !void {}
    };
    /// The callbacks before decision 163 ruling 6, each with the parameters it took then.
    const Body = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_body(_: *void, _: *RequestContext, _: *void, _: *std.Io.Reader, _: *Response) !void {}
    };
    const Writable = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_writable(_: *void, _: *RequestContext, _: *void, _: *Response) !void {}
    };
    const Finished = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_finished(_: *void, _: *RequestContext, _: *void, _: u8) void {}
    };
    const FinishedReturns = struct {
        pub const on_request = handlers.plain_on_request;
        pub fn on_finished(_: *void, _: *RequestContext, _: *void, _: server.Result) !void {}
    };
    const NotStruct = struct {
        pub const State = u8;
        pub fn on_request(_: *void, _: *RequestContext, _: *u8, _: *const Request, _: *Response) !void {}
    };
    const FinishedParameters = struct {
        pub fn on_finished(_: *void, _: u8, _: server.Result) void {}
    };
    const RequestParameters = struct {
        pub fn on_request(_: *void, _: *RequestContext, _: *const Request) server.middleware.Next {
            return .next;
        }
    };
    const FinishedLate = struct {
        pub fn on_finished(_: *void, _: *RequestContext, _: server.Result) !void {}
    };
    const NoNext = struct {
        pub fn on_request(_: *void, _: *RequestContext, _: *const Request, _: *Response) !void {}
    };
    const Defaults = struct {
        pub const State = struct { count: u8 };
        pub fn on_request(_: *void, _: *RequestContext, _: *State, _: *const Request, _: *Response) !void {}
    };
    const WrapDefaults = struct {
        pub const State = struct { count: u8 };
        pub fn wrap_body(_: *void, _: *RequestContext, _: *State, _: *const Request, _: *std.Io.Reader) ?*std.Io.Reader {
            return null;
        }
    };
    const WrapBody = struct {
        pub fn wrap_body(_: *void, _: *RequestContext, _: *void, _: *const Request, _: *std.Io.Reader) *std.Io.Reader {
            unreachable;
        }
    };
    const WrapResponse = struct {
        pub fn wrap_response(_: *void, _: *RequestContext, _: *void, _: *const Request, _: *std.Io.Writer) ?*std.Io.Writer {
            return null;
        }
    };
    const FinishAlone = struct {
        pub fn on_finished(_: *void, _: *RequestContext, _: server.Result) void {}
        pub fn finish_response(_: *void, _: *RequestContext, _: *void) !void {}
    };
};

comptime {
    _ = server.Router(void, table_of(@field(tables, case)), .{ .requests = 1, .response_buffer_bytes = 0, .request_body_bytes = 0, .request_header_bytes = 0 });
}

/// The route table of a case: the whole route table a case holds in `whole_table`, and else a
/// route table of the case's route entries.
fn table_of(comptime held: anytype) TableOf(@TypeOf(held)) {
    if (comptime is_whole(@TypeOf(held))) return held.whole_table;
    return .{ .error_handler = on_error, .routes = held };
}

fn TableOf(comptime Held: type) type {
    if (is_whole(Held)) return @FieldType(Held, "whole_table");
    return struct { error_handler: @TypeOf(on_error), routes: Held };
}

fn is_whole(comptime Held: type) bool {
    return @typeInfo(Held) == .@"struct" and @hasField(Held, "whole_table");
}

/// The function of every route of the fixture.
fn route(_: *void, _: *server.RequestContext, _: *const server.Request, _: *server.Response) !void {}

fn on_error(_: *void, _: *server.RequestContext, _: *const server.Request, _: anyerror, _: *server.Response) void {}
