//! What the websocket hostile check requires of each call (`websocket_hostile_world.zig`): a
//! run that breaks one of these stops, and names it. Split off the world for length.

pub const Violation = error{
    /// `receive` consumed more bytes than it was given.
    ConsumedPastInput,
    /// `receive` returned its error and the connection names no failure.
    FailureNotRecorded,
    /// `receive` returned bytes that lie in neither buffer it was given.
    DataOutsideBuffers,
    /// A call returned more bytes than its space, or wrote past its space.
    WrittenPastBuffer,
    /// `receive` refused bytes of a peer that sends no false value.
    HonestPeerRefused,
    /// `receive` returned an event that the peer's frames do not hold, or other bytes.
    EventDiffers,
    /// The subject wrote bytes that its peer does not read as frames.
    WrittenUnreadable,
    /// The subject's peer read an event that the program's calls do not give, or other bytes.
    WrittenDiffers,
    /// The subject wrote a frame after its Close frame (RFC 6455 §5.5.1).
    WrittenAfterClose,
    /// `closed`, `transport_closed` or `message_len` gave another answer than the frames that
    /// passed.
    StateDiffers,
    /// `receive_into`, `peek_message` or `take_message` wrote a byte of its input.
    InputWritten,
};
