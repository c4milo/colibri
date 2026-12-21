//! sapo's proofs of `wire.varint`, the QUIC variable-length integer of RFC 9000 §16 (decision
//! 197). CBMC checks each proof for every value of its inputs. Each safety check that a proof
//! reaches is a property too: an overflow, an index out of bounds and each assertion of `wire`.
const sapo = @import("sapo");
const wire = @import("wire");
const core = wire.core;
const protocol = wire.constants.protocol;

/// One byte past the longest encoding, so a proof also gives `decode` a byte that follows one
/// integer.
const input_len_max = protocol.varint_len_max + 1;

/// The loops of `decode` and of `encode_with_len` take one pass for each byte of an encoding, and
/// the loop that makes an input one pass for each byte of the input. CBMC unwinds one pass more,
/// to check that none is left.
const unwind = input_len_max + 1;

/// A length of RFC 9000 §16, any of the four.
fn any_length() u8 {
    const index = sapo.any(u2);
    return protocol.varint_lens[index];
}

/// The largest value that `encoded_len` bytes carry: each bit but the two length bits.
fn value_max_of(encoded_len: u8) u64 {
    const value_bits = @as(u8, @bitSizeOf(u8)) * encoded_len - protocol.varint_length_bits;
    return (@as(u64, 1) << @intCast(value_bits)) - 1;
}

pub const proof_encode_then_decode_gives_the_value_options: sapo.Options = .{ .unwind = unwind };
/// Each value, written in each length that carries it, decodes to that value and that length.
pub fn proof_encode_then_decode_gives_the_value() void {
    const value = sapo.any(u64);
    sapo.assume(value <= protocol.varint_value_max);
    const encoded_len = any_length();
    sapo.assume(encoded_len >= wire.varint.encoded_len_minimal(value));
    var storage: [protocol.varint_len_max]u8 = undefined;
    var writer = core.Writer.init(&storage);
    wire.varint.encode_with_len(&writer, value, encoded_len) catch unreachable;
    sapo.assert(writer.written().len == encoded_len, "encode_with_len writes the length it takes");
    var reader = core.Reader.init(writer.written());
    const decoded = wire.varint.decode(&reader) catch unreachable;
    sapo.assert(decoded.value == value, "decode gives the value that encode_with_len wrote");
    sapo.assert(decoded.encoded_len == encoded_len, "decode gives the length that encode_with_len wrote");
    sapo.assert(reader.remaining_len() == 0, "decode takes each byte that encode_with_len wrote");
}

pub const proof_decode_then_encode_gives_the_bytes_options: sapo.Options = .{ .unwind = unwind };
/// Any bytes decode to an integer whose encoding is the bytes that `decode` took, or to an error
/// that takes no byte.
pub fn proof_decode_then_encode_gives_the_bytes() void {
    var input_storage: [input_len_max]u8 = undefined;
    const input = sapo.any_slice(u8, &input_storage);
    var reader = core.Reader.init(input);
    const decoded = wire.varint.decode(&reader) catch {
        sapo.assert(reader.remaining_len() == input.len, "a refused integer takes no byte");
        return;
    };
    const taken = input[0 .. input.len - reader.remaining_len()];
    sapo.assert(taken.len == decoded.encoded_len, "decode takes the length that it gives");
    var output_storage: [protocol.varint_len_max]u8 = undefined;
    var writer = core.Writer.init(&output_storage);
    wire.varint.encode_with_len(&writer, decoded.value, decoded.encoded_len) catch unreachable;
    for (taken, writer.written()) |read, written| {
        sapo.assert(read == written, "encode_with_len writes the bytes that decode took");
    }
}

/// `encoded_len_minimal` gives a length that carries the value, and no shorter length does.
pub fn proof_encoded_len_minimal_gives_the_fewest_bytes() void {
    const value = sapo.any(u64);
    sapo.assume(value <= protocol.varint_value_max);
    const encoded_len = wire.varint.encoded_len_minimal(value);
    sapo.assert(value <= value_max_of(encoded_len), "the length carries the value");
    if (encoded_len > protocol.varint_lens[0]) {
        sapo.assert(value > value_max_of(encoded_len >> 1), "the next shorter length does not carry the value");
    }
}
