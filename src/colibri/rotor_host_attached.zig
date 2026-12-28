//! colibri's host for `.attached` (decision 205): it does each operation that a driver writes on a
//! Rotor reactor that the program owns and ticks, beside the other parts of the program. It shares
//! the sockets' table, the submits and the completions with the host of `.private`
//! (`rotor_host.zig`, `rotor_host_submit.zig`). It ticks nothing and ends no loop.
//!
//! It holds three things on the reactor, and each one stays in place until `leave`:
//! - A `Record` for each operation in flight. Rotor calls it with the operation's event, so no
//!   event of colibri reaches the program.
//! - A task, which takes the driver's turn. It runs in the scheduling group that the program chose,
//!   so the group's shares decide how often it runs while other groups have work (Rotor's decision
//!   30).
//! - A poller, which bounds the wait of each tick at the driver's next deadline.
//!
//! A UDP socket's datagrams wait in the receive buffers until a turn takes them
//! (`rotor_host_attached_datagrams.zig`), so each route and handler runs inside a turn.
//!
//! The driver's object is erased, as its router is (`erased.zig`), because the type of an object
//! holds the type of its host.
const std = @import("std");
const assert = std.debug.assert;
const rotor = @import("rotor");
const errors = @import("errors.zig");
const host = @import("host.zig");
const operation_table = @import("operation_table.zig");
const rotor_host = @import("rotor_host.zig");
const submit_module = @import("rotor_host_submit.zig");
const udp = @import("rotor_host_udp.zig");
const constants = @import("constants.zig");
const Waiting = @import("rotor_host_attached_datagrams.zig").Waiting;

pub const SharedLoop = rotor.SharedLoop;
pub const SchedulingGroup = rotor.SchedulingGroup;
pub const Descriptor = rotor.Descriptor;
pub const client_address = @import("rotor_host_address.zig").client_address;

/// The units that a turn adds to the cost of its task at most: the most of one run, less the one
/// that the task itself costs (Rotor's decision 30).
const turn_charge_max = rotor.constants.task_charge_max - 1;

/// The units that `turned` adds. Each operation, and each datagram that the turn took, is about as much
/// work as the task's own unit. A turn that left work reached a bound, whatever it wrote, so it pays the
/// most.
fn turn_charge(turned: host.Turn, datagrams: usize) u16 {
    if (turned.wait == .now) return turn_charge_max;
    return @intCast(@min(turned.operations + datagrams, turn_charge_max));
}

/// The object that a host runs. It is also the driver that `rotor_host.zig` calls, with itself as
/// the context.
const Object = struct {
    pointer: *anyopaque,
    turn_fn: *const fn (pointer: *anyopaque, now_ns: u64, operations: []host.Operation) host.Turn,
    complete_fn: *const fn (pointer: *anyopaque, completion: *const host.Completion, now_ns: u64) void,
    /// The object's count of the events that this half of its turn may still handle, which the host
    /// starts and reads as it takes the datagrams (`pending_sockets.zig`).
    events_left: *usize,

    /// Keeps `object`, a pointer to a `Server` or a `Client`, whose driver is `driver`.
    fn init(object: anytype, comptime driver: type) Object {
        const Calls = struct {
            fn typed(pointer: *anyopaque) @TypeOf(object) {
                return @ptrCast(@alignCast(pointer));
            }
            fn turn(pointer: *anyopaque, now_ns: u64, operations: []host.Operation) host.Turn {
                return driver.turn(typed(pointer), now_ns, operations);
            }
            fn complete(pointer: *anyopaque, completion: *const host.Completion, now_ns: u64) void {
                driver.complete(typed(pointer), completion, now_ns);
            }
        };
        return .{ .pointer = object, .turn_fn = Calls.turn, .complete_fn = Calls.complete, .events_left = &object.events_left };
    }

    pub fn turn(object: Object, now_ns: u64, operations: []host.Operation) host.Turn {
        return object.turn_fn(object.pointer, now_ns, operations);
    }

    pub fn complete(object: Object, completion: *const host.Completion, now_ns: u64) void {
        object.complete_fn(object.pointer, completion, now_ns);
    }
};

/// The host of an object with `sockets_max` sockets, `operations_max` operations in flight, and
/// `slots` slots in its operation table, and with UDP sockets when `datagrams` is set.
pub fn Host(comptime sockets_max: u16, comptime operations_max: u32, comptime slots: u32, comptime datagrams: bool) type {
    return struct {
        const Self = @This();
        pub const has_datagrams = datagrams;
        /// The operations one turn writes at most: each one that can be in flight, and a cancel
        /// for each socket.
        const written_max = operations_max + sockets_max;

        shared: *SharedLoop,
        group: SchedulingGroup,
        /// Whether the object is on the reactor: from `join` to `leave`.
        joined: bool,
        /// Whether the reactor holds the receive buffers of `udp`.
        holds_buffers: bool,
        object: Object,
        /// When the last turn asked for the next one.
        wait: host.Wait,
        poller: rotor.Poller,
        turn_task: rotor.Task,
        /// One for each slot of the driver's operation table, which holds one operation at a time.
        records: [slots]Record,
        /// The datagrams that no turn took yet.
        waiting: if (datagrams) Waiting else void,
        // The fields below are those of `rotor_host.Host`, which its functions read.
        operations: [written_max]host.Operation,
        descriptors: [sockets_max]rotor.Descriptor,
        states: [sockets_max]rotor_host.SocketState,
        addresses: [sockets_max]rotor.Address,
        unix_address: ?rotor.UnixAddress,
        cancelable: [sockets_max]host.OperationId,
        handles: [sockets_max]rotor.Handle,
        refused: [written_max]host.Completion,
        refused_len: u32,
        udp: if (datagrams) udp.Datagrams else void,
        bound_port: u16,

        pub const prepare = rotor_host.host_prepare;
        pub const listen = rotor_host.host_listen;
        pub const bind_datagram = rotor_host.host_bind_datagram;
        pub const bind_datagram_any = rotor_host.host_bind_datagram_any;
        pub const descriptor_of = rotor_host.host_descriptor_of;
        pub const open = rotor_host.host_open;
        pub const opened = rotor_host.host_opened;
        pub const take = rotor_host.host_take;
        pub const close_open = rotor_host.host_close_open;
        pub const close_socket = rotor_host.host_close_socket;
        pub const close_ended = rotor_host.host_close_ended;
        pub const submit = submit_module.submit;
        pub const refuse = submit_module.refuse;
        pub const join = host_join;
        pub const leave = host_leave;
        pub const ask_turn = host_ask_turn;
        pub const take_datagrams = host_take_datagrams;

        /// What Rotor calls with the event of one operation. It takes the whole `user_data` of the
        /// operation, so it keeps the one that `rotor_host.user_data` made.
        const Record = struct {
            completion: rotor.Completion,
            host: *Self,
            user_data: u64,

            fn on_event(record: *Record, event: rotor.Event) void {
                var tagged = event;
                tagged.user_data = record.user_data;
                take_event(record.host, tagged);
            }
        };

        pub fn now_ns(self: *const Self) u64 {
            return self.shared.now_ns();
        }

        /// Whether the task that takes a turn is queued, so the object's memory is still in use.
        pub fn has_turn_left(self: *const Self) bool {
            return self.shared.is_scheduled(&self.turn_task);
        }

        fn on_turn(self: *Self) void {
            take_turn(self);
        }

        fn on_poll(self: *Self) rotor.WaitLimit {
            return limit_wait(self);
        }

        /// Submits one operation under the record of its slot. The reactor holds the operations of
        /// the whole program, so the program sizes it with each object's `operations_max`.
        pub fn submit_to_loop(self: *Self, operation: rotor.Operation, handles: []rotor.Handle) u32 {
            const record = &self.records[operation_table.slot_of(rotor_host.id_of(operation.user_data))];
            record.user_data = operation.user_data;
            return self.shared.submit(&.{rotor.Completion.mark(&record.completion, operation)}, handles);
        }

        /// The reactor took no operation. A datagram that it does not take is lost, as on a path that
        /// drops it, so only the other operations end here (`rotor_host_submit.zig`).
        pub fn loop_full(_: *const Self) noreturn {
            std.debug.panic("colibri: the program's reactor is full; give its Options.operations {d} more for this object (decision 205)", .{operations_max});
        }

        pub fn loop_of_datagrams(self: *Self) *SharedLoop {
            return self.shared;
        }

        pub fn cancel_on_loop(self: *Self, handle: rotor.Handle) void {
            self.shared.cancel(handle);
        }
    };
}

/// Adds `object`, which is started, to the reactor. The next tick takes its first turn. An object that
/// opened no UDP socket takes no buffer group, since the reactor has few and takes none back.
fn host_join(self: anytype, shared: *SharedLoop, group: SchedulingGroup, object: anytype, comptime driver: type, opened_udp: bool) errors.JoinError!void {
    const Self = @TypeOf(self.*);
    self.shared = shared;
    self.group = group;
    self.object = .init(object, driver);
    self.wait = .now;
    self.turn_task = .init(Self, "turn_task", Self.on_turn);
    for (&self.records) |*record| {
        record.* = .{ .completion = .init(Self.Record, "completion", Self.Record.on_event), .host = self, .user_data = 0 };
    }
    self.poller = .init(Self, "poller", Self.on_poll);
    try shared.add_poller(&self.poller);
    errdefer shared.remove_poller(&self.poller);
    self.holds_buffers = Self.has_datagrams and opened_udp;
    if (Self.has_datagrams) self.waiting.clear();
    if (Self.has_datagrams and opened_udp) try self.udp.start(shared, try shared.reserve_buffer_group());
    self.joined = true;
}

/// Takes the object off the reactor, once it holds no operation and no turn is queued, and
/// closes each socket that is still open, such as the one for UDP.
fn host_leave(self: anytype) void {
    const Self = @TypeOf(self.*);
    assert(!self.has_turn_left());
    self.shared.remove_poller(&self.poller);
    self.joined = false;
    if (Self.has_datagrams) {
        // The receive ended before the object stopped, so each buffer is back.
        assert(self.waiting.len == 0);
        if (self.holds_buffers) self.shared.release_buffers(self.udp.buffer_group);
    }
    self.close_open();
}

/// Queues the task that takes a turn, unless it is queued.
fn host_ask_turn(self: anytype) void {
    // The program may free the object's memory after `deinit`, so the reactor gets no task there.
    if (!self.joined) @panic("colibri: a call on an .attached object after deinit() (decision 205)");
    if (self.has_turn_left()) return;
    // A group takes 65,536 tasks, and each object queues one.
    self.shared.schedule_in(self.group, &self.turn_task) catch @panic("colibri: the scheduling group of an .attached object holds no more tasks (decision 205)");
}

/// Takes the turn that the task was queued for: the datagrams first, then the driver's turn.
fn take_turn(self: anytype) void {
    const Self = @TypeOf(self.*);
    const taken = if (Self.has_datagrams) self.take_datagrams(constants.limits.events_per_half_turn_max) else 0;
    var turned = rotor_host.take_turn(self, self.object, Object, self.now_ns());
    if (Self.has_datagrams and self.waiting.len > 0) turned.wait = .now;
    self.wait = turned.wait;
    self.shared.charge_task(turn_charge(turned, taken));
}

/// Gives the object the datagrams that waited longest, until the turn's bound on them or until they
/// brought `events_max` events, and returns how many it gave.
fn host_take_datagrams(self: anytype, events_max: usize) usize {
    self.object.events_left.* = events_max;
    for (0..constants.limits.datagrams_per_turn_max) |taken| {
        if (self.object.events_left.* == 0) return taken;
        const event = self.waiting.take() orelse return taken;
        rotor_host.deliver(self, self.object, Object, event, self.now_ns());
    }
    return constants.limits.datagrams_per_turn_max;
}

/// Asks for the turn that is due, or bounds the tick's wait at its instant. A tick with a
/// queued task does not wait.
fn limit_wait(self: anytype) rotor.WaitLimit {
    switch (self.wait) {
        .none => return .none,
        .at_ns => |at_ns| if (at_ns > self.now_ns()) return .at(at_ns),
        .now => {},
    }
    self.ask_turn();
    return .none;
}

/// Takes the event of one operation, whose `user_data` is the driver's again. A datagram waits for a
/// turn, and the driver gets every other event at once.
fn take_event(self: anytype, event: rotor.Event) void {
    if (@TypeOf(self.*).has_datagrams and rotor_host.tag_of(event).kind == .receive_datagram) {
        self.waiting.add(event);
    } else {
        rotor_host.deliver(self, self.object, Object, event, self.now_ns());
    }
    self.ask_turn();
}

test "decision 205: a turn pays for its operations and its datagrams, and the most when it left work" {
    const testing = std.testing;
    try testing.expectEqual(5, turn_charge(.{ .operations = 3, .wait = .none }, 2));
    try testing.expectEqual(turn_charge_max, turn_charge(.{ .operations = turn_charge_max, .wait = .none }, 1));
    try testing.expectEqual(turn_charge_max, turn_charge(.{ .operations = 0, .wait = .now }, 0));
}
