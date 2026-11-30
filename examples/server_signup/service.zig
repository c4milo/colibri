//! The routes of `server_signup.zig`: a sign-up form and an avatar upload, as a service takes
//! them with a route's `.form` (decision 180). This file is not an example by itself, but it holds
//! the code a service writes, and `docs/usage.md` quotes it from here.
//!
//! - `POST /signup` is a function route. The router reads the form, of either kind, and calls
//!   `signup` once the body ended, with the fields in `ctx.form(Signup)`. The route checks what
//!   the service needs of each field, and answers 422 with the field and what it needs, 409 to an
//!   address an account holds, or 303 to the new account.
//! - `POST /accounts/:id/avatar` is a stream route. `on_request` finds the account, or answers
//!   404. `on_file` gets the image in pieces as the bytes arrive, refuses a type that is no image
//!   with 415 and an image past `avatar_len_max` with 413, and hashes each piece. `on_form` gets
//!   the text fields once the body ended, keeps the avatar, and answers 201.
//!
//! The router answers by itself, with no call of a route: 415 to a body that is no form, 413 to
//! values past `request_body_bytes` or a body past the route's `.request_body_max`, and 400 to a
//! form that lacks a field with no default.
const std = @import("std");
const colibri = @import("colibri");
const server = colibri.server;
const http = colibri.http;

const Sha256 = std.crypto.hash.sha2.Sha256;

/// The accounts the service holds. A real service keeps them in its database.
const accounts_max = 64;
/// RFC 5321 §4.5.3.1.3: a path holds 256 bytes with its two angle brackets.
const email_len_max = 254;
const password_len_min = 12;
const password_len_max = 128;
const display_name_len_max = 64;
const alt_len_max = 200;
/// The largest avatar the service keeps, and the largest body of its upload. The router answers
/// 413 at the head to a Content-Length past `upload_len_max`.
const avatar_len_max = 512 * 1024;
const form_overhead_len_max = 4096;
const upload_len_max = avatar_len_max + form_overhead_len_max;
/// The image types the service takes for an avatar.
const image_types = [_][]const u8{ "image/png", "image/jpeg", "image/webp" };
/// The bytes of a new account's path, such as `/accounts/63`.
const location_len_max = 32;

/// The requests the router answers at once, and the memory of each: its response, the decoded
/// values of its form, and its copy of the request's head. A form whose values pass
/// `request_body_bytes` gets 413. A function route with `.form` runs once its body ended, so the
/// router keeps the head for it.
const requests_max = 32;
const response_buffer_bytes = 1024;
const request_body_bytes = 1024;
const request_header_bytes = 2048;

/// The sign-up form. A browser sends no pair for an unchecked box, so `newsletter` is null then,
/// and a form with no `plan` gets "free". The router answers 400 to a form with no `email` or no
/// `password`.
const Signup = struct {
    email: []const u8,
    password: []const u8,
    display_name: ?[]const u8,
    plan: []const u8 = "free",
    newsletter: ?[]const u8,
};

/// The text fields of the avatar's form. The image is no field: `on_file` gets its bytes.
const AvatarForm = struct {
    alt: []const u8 = "",
};

/// The account's number in the upload's path.
const AccountPath = struct { id: []const u8 };

const routes = .{
    .error_handler = on_error,
    .routes = .{
        .{ .post, "/signup", signup, .{ .form = Signup } },
        .{ .post, "/accounts/:id/avatar", AvatarUpload, .{ .path = AccountPath, .form = AvatarForm, .request_body_max = upload_len_max } },
    },
};

pub const Router = server.Router(Service, routes, .{
    .requests = requests_max,
    .response_buffer_bytes = response_buffer_bytes,
    .request_body_bytes = request_body_bytes,
    .request_header_bytes = request_header_bytes,
});

const Plan = enum { free, pro };

pub const Account = struct {
    email: Text(email_len_max) = .{},
    display_name: Text(display_name_len_max) = .{},
    plan: Plan = .free,
    newsletter: bool = false,
    avatar_sha256: ?[Sha256.digest_length]u8 = null,
    avatar_len: usize = 0,
    avatar_alt: Text(alt_len_max) = .{},
};

/// The service's state, which each route gets first.
pub const Service = struct {
    accounts: [accounts_max]Account = @splat(.{}),
    account_count: usize = 0,

    fn find(service: *const Service, email: []const u8) ?usize {
        for (service.accounts[0..service.account_count], 0..) |*account, index| {
            if (std.ascii.eqlIgnoreCase(account.email.get(), email)) return index;
        }
        return null;
    }
};

/// Takes the sign-up form. Its values are slices of the router's memory, valid during this call
/// alone, so the account keeps copies.
fn signup(service: *Service, ctx: *server.RequestContext, _: *const server.Request, response: *server.Response) !void {
    const form = ctx.form(Signup);
    if (!is_email(form.email)) return refuse(response, "email: write an address such as ada@example.com");
    if (form.password.len < password_len_min or form.password.len > password_len_max)
        return refuse(response, "password: use 12 to 128 characters");
    const plan = std.meta.stringToEnum(Plan, form.plan) orelse return refuse(response, "plan: choose free or pro");
    const name = form.display_name orelse form.email[0..std.mem.indexOfScalar(u8, form.email, '@').?];
    if (name.len == 0 or name.len > display_name_len_max) return refuse(response, "display_name: use 1 to 64 characters");
    if (service.find(form.email) != null) {
        response.status = .conflict;
        return response.body().writeAll("email: an account holds this address already\n");
    }
    if (service.account_count == accounts_max) return error.AccountsFull;
    const index = service.account_count;
    const account = &service.accounts[index];
    account.* = .{ .plan = plan, .newsletter = form.newsletter != null };
    account.email.set(form.email);
    account.display_name.set(name);
    // A real service keeps a slow hash of `form.password`, such as Argon2id's, never the password.
    service.account_count += 1;
    // RFC 9110 §15.4.4: 303 sends the browser on to the new account with a GET.
    var location: [location_len_max]u8 = undefined;
    response.status = .see_other;
    try response.header("location", try std.fmt.bufPrint(&location, "/accounts/{d}", .{index}));
}

/// The avatar's upload. It is a stream route, so the image comes in pieces as the bytes arrive,
/// and the service never holds the whole image.
const AvatarUpload = struct {
    /// What the route keeps for one upload, in the request's entry. Each request starts with these.
    pub const State = struct {
        account: usize = 0,
        sha256: Sha256 = .init(.{}),
        len: usize = 0,
        files: u8 = 0,
    };

    /// Runs at the head. Only this callback reads the path, so the route keeps the account's
    /// index. A response that ends here ends the request: the router drops the body.
    pub fn on_request(service: *Service, ctx: *server.RequestContext, state: *State, _: *const server.Request, response: *server.Response) !void {
        const id = std.fmt.parseInt(usize, ctx.path(AccountPath).id, 10) catch service.account_count;
        if (id >= service.account_count) return stop(response, .not_found);
        state.account = id;
    }

    /// Runs for each piece of a file part as it arrives, and with `end` once the part ended.
    pub fn on_file(_: *Service, _: *server.RequestContext, state: *State, file: *const server.FormFile, response: *server.Response) !void {
        // A file part of another name is no avatar, and the route drops its bytes.
        if (!std.mem.eql(u8, file.name, "avatar")) return;
        // RFC 7578 §4.4: a part that names no type is text/plain.
        if (!is_image(file.content_type orelse "text/plain")) return stop(response, .unsupported_media_type);
        state.len += file.bytes.len;
        if (state.len > avatar_len_max) return stop(response, .content_too_large);
        state.sha256.update(file.bytes);
        // A real service writes `file.bytes` to its object store here.
        state.files += @intFromBool(file.end);
    }

    /// Runs once the body ended, with the form's text fields.
    pub fn on_form(service: *Service, ctx: *server.RequestContext, state: *State, response: *server.Response) !void {
        if (state.files != 1) return refuse(response, "avatar: send one image");
        const form = ctx.form(AvatarForm);
        if (form.alt.len > alt_len_max) return refuse(response, "alt: use 200 characters at most");
        const account = &service.accounts[state.account];
        const digest = state.sha256.finalResult();
        account.avatar_sha256 = digest;
        account.avatar_len = state.len;
        account.avatar_alt.set(form.alt);
        response.status = .created;
        try response.header("content-type", "application/json");
        try response.body().print("{{\"sha256\":\"{s}\",\"bytes\":{d}}}\n", .{ std.fmt.bytesToHex(digest, .lower), state.len });
    }
};

/// Answers 422: the form is well formed, and the service cannot take it (RFC 9110 §15.5.21).
fn refuse(response: *server.Response, reason: []const u8) !void {
    response.status = .unprocessable_content;
    try response.body().print("{s}\n", .{reason});
}

/// Ends the response with `status`. The router calls no other callback of the request, and drops
/// the rest of its body.
fn stop(response: *server.Response, status: http.Status) !void {
    response.status = status;
    try response.end();
}

/// Chooses the status after a route's error, while the head has not gone out.
fn on_error(_: *Service, _: *server.RequestContext, _: *const server.Request, failure: anyerror, response: *server.Response) void {
    response.status = switch (failure) {
        error.AccountsFull => .service_unavailable,
        else => .internal_server_error,
    };
}

/// The shape of an address: a local part, one "@", and a domain with a dot inside it. The real
/// check is a mail that the account answers.
fn is_email(email: []const u8) bool {
    if (email.len > email_len_max) return false;
    const at = std.mem.indexOfScalar(u8, email, '@') orelse return false;
    const domain = email[at + 1 ..];
    if (at == 0 or std.mem.indexOfScalar(u8, domain, '@') != null) return false;
    const dot = std.mem.lastIndexOfScalar(u8, domain, '.') orelse return false;
    return dot > 0 and dot < domain.len - 1;
}

fn is_image(content_type: []const u8) bool {
    for (image_types) |image_type| {
        if (std.ascii.eqlIgnoreCase(content_type, image_type)) return true;
    }
    return false;
}

/// Text of `len_max` bytes at most, which an account keeps past the request.
fn Text(comptime len_max: usize) type {
    return struct {
        bytes: [len_max]u8 = undefined,
        len: usize = 0,

        const Self = @This();

        fn set(text: *Self, value: []const u8) void {
            std.debug.assert(value.len <= len_max);
            @memcpy(text.bytes[0..value.len], value);
            text.len = value.len;
        }

        pub fn get(text: *const Self) []const u8 {
            return text.bytes[0..text.len];
        }
    };
}
