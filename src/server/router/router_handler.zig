//! The compile-time checks of each route's function or struct (decision 127 ruling 3, design §8
//! step 25.4). A route whose function does not fit the four parameters of decision 163, whose path
//! struct does not name its pattern's parameters, or whose options the router does not read, does
//! not compile. The compile error names the route, as decision 122's refusals do.
const std = @import("std");
const http = @import("http");
const event = @import("../event.zig");
const Response = @import("../response/response.zig").Response;
const RequestBodyStream = @import("../request_body_stream.zig").RequestBodyStream;
const RequestContext = @import("../request_context.zig").RequestContext;
const FormFile = @import("../form_file.zig").FormFile;
const router_pattern = @import("router_pattern.zig");
const router_call = @import("router_call.zig");
const middleware = @import("../middleware.zig");
const router_wrap = @import("router_wrap.zig");

/// Why the router refuses a route's handler. Each name is the one the compile error writes.
pub const Reason = enum {
    handler_type,
    stream_callbacks,
    on_request_missing,
    parameters_count,
    context_parameter,
    request_context_parameter,
    state_parameter,
    request_parameter,
    path_parameter,
    path_fields_differ,
    query_parameter,
    form_parameter,
    form_on_data,
    form_callbacks,
    response_parameter,
    return_type,
    on_data_parameters,
    next_parameters,
    on_timer_parameters,
    on_finished_parameters,
    on_file_parameters,
    on_form_parameters,
    state_defaults,
    option_unknown,
    middleware_type,
    middleware_hooks,
    middleware_on_request,
    middleware_on_finished,
    middleware_state_defaults,
    middleware_wrap_body,
    middleware_wrap_response,
    middleware_finish_response,

    /// The sentence that the compile error writes after the name. Comptime-only.
    pub fn sentence(reason: Reason) []const u8 {
        return switch (reason) {
            .handler_type => "a route holds a function, or a struct with on_request (decision 127)",
            .stream_callbacks => "a struct route is a stream: it declares on_data and next in place of on_body and on_writable (decision 163 ruling 6)",
            .on_request_missing => "a struct route declares pub fn on_request (decision 127)",
            .parameters_count => "a route's function takes the context, *server.RequestContext, the request and the response, and on_request a *State after the request context (decision 163)",
            .context_parameter => "the first parameter is a pointer to the router's Context",
            .request_context_parameter => "the parameter after the context is *server.RequestContext (decision 163)",
            .state_parameter => "on_request, on_data, next and on_finished take a *State after the request context",
            .request_parameter => "the request parameter is *const server.Request",
            .path_parameter => "a route's .path is void, or a struct of []const u8 fields (decision 163)",
            .path_fields_differ => "the .path struct has one field for each parameter of the pattern, and rest for its \"*\"",
            .query_parameter => "a route's .query is void, http.QueryParameters, or a struct of []const u8 and ?[]const u8 fields (decision 163)",
            .form_parameter => "a route's .form is void, http.QueryParameters, or a struct of []const u8 and ?[]const u8 fields (decision 180)",
            .form_on_data => "a stream route with .form declares on_file and on_form, and no on_data, since the router reads its body (decision 180)",
            .form_callbacks => "on_file and on_form are callbacks of a stream route with .form (decision 180)",
            .response_parameter => "the last parameter is *server.Response, in a function and in each callback of a struct route",
            .return_type => "a route's function returns void or an error union of void",
            .on_data_parameters => "on_data takes the context, *server.RequestContext, *State, *server.RequestBodyStream and *server.Response",
            .next_parameters => "next takes the context, *server.RequestContext, *State and *server.Response",
            .on_timer_parameters => "on_timer takes the context, *server.RequestContext, *State and *server.Response (decision 192)",
            .on_finished_parameters => "finished takes the context, *server.RequestContext, *State and server.Result, and returns void",
            .on_file_parameters => "on_file takes the context, *server.RequestContext, *State, *const server.FormFile and *server.Response",
            .on_form_parameters => "on_form takes the context, *server.RequestContext, *State and *server.Response",
            .state_defaults => "each field of State has a default value, which each request starts from",
            .option_unknown => "a route's options are path, query, form, request_body_max and middleware",
            .middleware_type => "middleware is a tuple of structs (decision 127 ruling 5)",
            .middleware_hooks => "a middleware declares one or more of on_request, on_finished, wrap_body and wrap_response (decision 127 ruling 5)",
            .middleware_on_finished => "a middleware's on_finished takes the context, *server.RequestContext and server.Result, and returns void",
            .middleware_on_request => "a middleware's on_request takes the context, *server.RequestContext, *const server.Request and *server.Response, and returns server.middleware.Next",
            .middleware_state_defaults => "each field of a middleware's State has a default value, which each request starts from",
            .middleware_wrap_body => "wrap_body takes the context, *server.RequestContext, *State, *const server.Request and *std.Io.Reader, and returns ?*std.Io.Reader",
            .middleware_wrap_response => "wrap_response takes the context, *server.RequestContext, *State, *const server.Request, *server.Response and *std.Io.Writer, and returns ?*std.Io.Writer",
            .middleware_finish_response => "finish_response goes with wrap_response, takes the context, *server.RequestContext and *State, and returns an error union of void",
        };
    }
};

/// Stops the compile at the first middleware of the route table, then the first route, whose
/// handler the router refuses. Comptime-only.
pub fn check(comptime Context: type, comptime table: anytype) void {
    if (chain_refusal(Context, router_call.table_chain(table))) |reason| {
        @compileError(std.fmt.comptimePrint("server.Router: middleware: {s}: {s}", .{ @tagName(reason), reason.sentence() }));
    }
    const routes = table.routes;
    for (0..routes.len) |index| {
        if (refusal_of(Context, routes[index])) |reason| {
            @compileError(std.fmt.comptimePrint("server.Router: route {d}, \"{s}\": {s}: {s}", .{
                index, routes[index][1], @tagName(reason), reason.sentence(),
            }));
        }
    }
}

/// The first refusal of one route, or null. Comptime-only.
pub fn refusal_of(comptime Context: type, comptime entry: anytype) ?Reason {
    const handler = entry[router_call.handler_part];
    if (options_refusal(Context, entry)) |reason| return reason;
    if (comptime !router_call.is_struct(handler)) {
        const Function = function_type(@TypeOf(handler)) orelse return .handler_type;
        return function_refusal(Context, null, Function);
    }
    if (@typeInfo(handler) != .@"struct") return .handler_type;
    // Decision 163 ruling 6: `on_data` and `next` take the place of `on_body` and `on_writable`.
    if (@hasDecl(handler, "on_body") or @hasDecl(handler, "on_writable")) return .stream_callbacks;
    if (!@hasDecl(handler, "on_request")) return .on_request_missing;
    const State = router_call.State(handler);
    if (state_refusal(State)) |reason| return reason;
    if (function_refusal(Context, State, @TypeOf(handler.on_request))) |reason| return reason;
    if (calls_refusal(Context, State, handler)) |reason| return reason;
    return form_refusal(Context, State, handler, has_form(entry));
}

/// Whether a route entry names a `.form` of fields (decision 180). Comptime-only.
fn has_form(comptime entry: anytype) bool {
    if (entry.len <= router_call.options_part) return false;
    const Options = @TypeOf(entry[router_call.options_part]);
    return @hasField(Options, "form") and entry[router_call.options_part].form != void;
}

fn options_refusal(comptime Context: type, comptime entry: anytype) ?Reason {
    if (entry.len <= router_call.options_part) return null;
    const Options = @TypeOf(entry[router_call.options_part]);
    if (@typeInfo(Options) != .@"struct") return .option_unknown;
    for (@typeInfo(Options).@"struct".fields) |field| {
        const known = @hasField(router_call.RouteOptions, field.name) or std.mem.eql(u8, field.name, router_call.middleware_field);
        if (!known) return .option_unknown;
    }
    if (@hasField(Options, router_call.middleware_field)) {
        if (chain_refusal(Context, @field(entry[router_call.options_part], router_call.middleware_field))) |reason| return reason;
    }
    return types_refusal(Options, entry);
}

/// The first refusal of a route's `.path` and `.query`, or null. Decision 163 ruling 3: the path
/// and the query are the route's options, and each one names a type.
fn types_refusal(comptime Options: type, comptime entry: anytype) ?Reason {
    if (@hasField(Options, "path")) {
        const path = entry[router_call.options_part].path;
        if (@TypeOf(path) != type) return .path_parameter;
        if (path_refusal(path, entry[1])) |reason| return reason;
    }
    if (@hasField(Options, "query")) {
        const query = entry[router_call.options_part].query;
        if (@TypeOf(query) != type or !is_query(query)) return .query_parameter;
    }
    if (@hasField(Options, "form")) {
        const form = entry[router_call.options_part].form;
        // A form's fields follow a query's rules (decision 180 ruling 3).
        if (@TypeOf(form) != type or !is_query(form)) return .form_parameter;
    }
    return null;
}

/// The first refusal of a stream route's callbacks of a form, or null (decision 180).
fn form_refusal(comptime Context: type, comptime State: type, comptime handler: type, comptime named: bool) ?Reason {
    const Stated = if (State == void) *void else *State;
    const file = @hasDecl(handler, "on_file");
    const form = @hasDecl(handler, "on_form");
    if (!named) return if (file or form) .form_callbacks else null;
    if (@hasDecl(handler, "on_data")) return .form_on_data;
    if (file and !takes(handler.on_file, &.{ *Context, *RequestContext, Stated, *const FormFile, *Response })) return .on_file_parameters;
    if (form and !takes(handler.on_form, &.{ *Context, *RequestContext, Stated, *Response })) return .on_form_parameters;
    return null;
}

/// The first refusal of a tuple of middleware, or null.
fn chain_refusal(comptime Context: type, comptime chain: anytype) ?Reason {
    const info = @typeInfo(@TypeOf(chain));
    if (info != .@"struct" or !info.@"struct".is_tuple) return .middleware_type;
    for (0..chain.len) |index| {
        if (@TypeOf(chain[index]) != type or @typeInfo(chain[index]) != .@"struct") return .middleware_type;
        if (hooks_refusal(Context, chain[index])) |reason| return reason;
    }
    return null;
}

/// The first refusal of one middleware's hooks, or null.
fn hooks_refusal(comptime Context: type, comptime Middleware: type) ?Reason {
    const requested = @hasDecl(Middleware, "on_request");
    const finished = @hasDecl(Middleware, "on_finished");
    if (!requested and !finished and !router_wrap.wraps(Middleware)) return .middleware_hooks;
    if (state_refusal(router_wrap.State(Middleware)) != null) return .middleware_state_defaults;
    if (wrap_refusal(Context, Middleware)) |reason| return reason;
    if (requested) {
        if (!fits(@TypeOf(Middleware.on_request), &.{ *Context, *RequestContext, *const event.Request, *Response }, middleware.Next, true)) return .middleware_on_request;
    }
    if (finished) {
        if (!fits(@TypeOf(Middleware.on_finished), &.{ *Context, *RequestContext, event.Result }, void, false)) return .middleware_on_finished;
    }
    return null;
}

/// The first refusal of a middleware's `wrap_body`, `wrap_response` and `finish_response`, or
/// null (design §8 step 25.6).
fn wrap_refusal(comptime Context: type, comptime Middleware: type) ?Reason {
    const Stated = router_wrap.StatePointer(Middleware);
    if (@hasDecl(Middleware, "wrap_body")) {
        if (!fits(@TypeOf(Middleware.wrap_body), &.{ *Context, *RequestContext, Stated, *const event.Request, *std.Io.Reader }, ?*std.Io.Reader, false)) return .middleware_wrap_body;
    }
    if (@hasDecl(Middleware, "wrap_response")) {
        if (!fits(@TypeOf(Middleware.wrap_response), &.{ *Context, *RequestContext, Stated, *const event.Request, *Response, *std.Io.Writer }, ?*std.Io.Writer, false)) return .middleware_wrap_response;
    }
    if (@hasDecl(Middleware, "finish_response")) {
        if (!@hasDecl(Middleware, "wrap_response")) return .middleware_finish_response;
        if (!takes(Middleware.finish_response, &.{ *Context, *RequestContext, Stated })) return .middleware_finish_response;
    }
    return null;
}

/// Whether `Hook` is a function that takes exactly `types` and returns `Return`, or an error union
/// of it when `fallible` is true.
fn fits(comptime Hook: type, comptime types: []const type, comptime Return: type, comptime fallible: bool) bool {
    const info = @typeInfo(Hook);
    if (info != .@"fn" or !takes_types(info.@"fn", types)) return false;
    const returned = info.@"fn".return_type.?;
    return if (fallible) returns(returned, Return) else returned == Return;
}

/// Whether `info`'s parameters are exactly `types`.
fn takes_types(comptime info: std.builtin.Type.Fn, comptime types: []const type) bool {
    if (info.params.len != types.len) return false;
    for (info.params, types) |param, expected| {
        if (param.type != expected) return false;
    }
    return true;
}

/// Whether `Return` is `Payload`, or an error union of it.
fn returns(comptime Return: type, comptime Payload: type) bool {
    return switch (@typeInfo(Return)) {
        .error_union => |union_info| union_info.payload == Payload,
        else => Return == Payload,
    };
}

/// The function type of a function, or of a pointer to one, or null.
fn function_type(comptime Handler: type) ?type {
    return switch (@typeInfo(Handler)) {
        .@"fn" => Handler,
        .pointer => |pointer| if (@typeInfo(pointer.child) == .@"fn") pointer.child else null,
        else => null,
    };
}

/// The checks of a function, or of a struct's `on_request`, which takes `*State` after the
/// request context. `State` is null for a function, and `void` for a struct with no `State`.
fn function_refusal(comptime Context: type, comptime State: ?type, comptime Function: type) ?Reason {
    const info = @typeInfo(Function).@"fn";
    const params = info.params;
    const stated: usize = @intFromBool(State != null);
    if (params.len != function_parameters + stated) return .parameters_count;
    if (params[0].type != *Context) return .context_parameter;
    if (params[request_context_index].type != *RequestContext) return .request_context_parameter;
    if (State) |Held| {
        if (params[state_index].type != *Held) return .state_parameter;
    }
    if (params[request_index + stated].type != *const event.Request) return .request_parameter;
    if (params[response_index + stated].type != *Response) return .response_parameter;
    if (!returns_void(info.return_type.?)) return .return_type;
    return null;
}

/// A function's parameters: the context, the request context, the request and the response, at
/// these places (decision 163). A struct's `on_request` takes its state after the request
/// context, one place on.
const function_parameters = 4;
const request_context_index = 1;
const state_index = 2;
const request_index = 2;
const response_index = 3;

fn path_refusal(comptime Path: type, comptime pattern: []const u8) ?Reason {
    // A route that takes void reads none of its pattern's parameters.
    if (Path == void) return null;
    const names = parameter_names(pattern);
    if (@typeInfo(Path) != .@"struct") return .path_parameter;
    const fields = @typeInfo(Path).@"struct".fields;
    for (fields) |field| {
        if (field.type != []const u8) return .path_parameter;
    }
    if (fields.len != names.len) return .path_fields_differ;
    for (names) |name| {
        if (!@hasField(Path, name)) return .path_fields_differ;
    }
    return null;
}

/// The field names a path struct holds for `pattern`: each parameter's name, and `rest` for the
/// wildcard. Comptime-only.
fn parameter_names(comptime pattern: []const u8) []const []const u8 {
    var names: []const []const u8 = &.{};
    var segments = std.mem.splitScalar(u8, pattern[1..], router_pattern.separator);
    while (segments.next()) |segment| {
        if (router_pattern.is_parameter(segment)) names = names ++ .{router_pattern.parameter_name(segment)};
        if (router_pattern.is_wildcard(segment)) names = names ++ .{"rest"};
    }
    return names;
}

fn is_query(comptime Query: type) bool {
    if (Query == void or Query == http.QueryParameters) return true;
    if (@typeInfo(Query) != .@"struct") return false;
    for (@typeInfo(Query).@"struct".fields) |field| {
        if (field.type != []const u8 and field.type != ?[]const u8) return false;
    }
    return true;
}

fn returns_void(comptime Return: type) bool {
    return switch (@typeInfo(Return)) {
        .void => true,
        .error_union => |union_info| union_info.payload == void,
        else => false,
    };
}

fn state_refusal(comptime State: type) ?Reason {
    if (State == void) return null;
    if (@typeInfo(State) != .@"struct") return .state_defaults;
    for (@typeInfo(State).@"struct".fields) |field| {
        if (field.default_value_ptr == null) return .state_defaults;
    }
    return null;
}

/// The checks of a struct route's `on_data`, `next`, `on_timer` and `on_finished`.
fn calls_refusal(comptime Context: type, comptime State: type, comptime handler: type) ?Reason {
    const Stated = if (State == void) *void else *State;
    if (@hasDecl(handler, "on_data") and !takes(handler.on_data, &.{ *Context, *RequestContext, Stated, *RequestBodyStream, *Response })) return .on_data_parameters;
    if (@hasDecl(handler, "next") and !takes(handler.next, &.{ *Context, *RequestContext, Stated, *Response })) return .next_parameters;
    if (@hasDecl(handler, "on_timer") and !takes(handler.on_timer, &.{ *Context, *RequestContext, Stated, *Response })) return .on_timer_parameters;
    if (@hasDecl(handler, "on_finished")) {
        if (!takes(handler.on_finished, &.{ *Context, *RequestContext, Stated, event.Result })) return .on_finished_parameters;
        if (@typeInfo(@TypeOf(handler.on_finished)).@"fn".return_type.? != void) return .on_finished_parameters;
    }
    return null;
}

/// Whether `function` takes exactly `types` and returns void or an error union of void.
fn takes(comptime function: anytype, comptime types: []const type) bool {
    const info = @typeInfo(@TypeOf(function));
    if (info != .@"fn" or info.@"fn".params.len != types.len) return false;
    for (info.@"fn".params, types) |param, expected| {
        if (param.type != expected) return false;
    }
    return returns_void(info.@"fn".return_type.?);
}
