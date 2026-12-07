const Vector = @Vector(4, u64);

fn firstVector(index: usize, seed: u64, stride: u64) Vector {
    const base: Vector = @splat(seed +% (index *% 4 *% stride));
    return base +% (Vector{ 0, 1, 2, 3 } *% @as(Vector, @splat(stride)));
}

export fn ramcheckFill(buffer: [*]volatile Vector, begin: usize, end: usize, seed: u64, stride: u64, invert: u64) void {
    var value = firstVector(begin, seed, stride);
    const step: Vector = @splat(4 *% stride);
    const mask: Vector = @splat(invert);
    for (begin..end) |index| {
        buffer[index] = value ^ mask;
        value +%= step;
    }
}

export fn ramcheckVerify(buffer: [*]const volatile Vector, begin: usize, end: usize, seed: u64, stride: u64, invert: u64, expected: *u64, found: *u64) usize {
    var value = firstVector(begin, seed, stride);
    const step: Vector = @splat(4 *% stride);
    const mask: Vector = @splat(invert);
    for (begin..end) |index| {
        const actual = buffer[index];
        const wanted = value ^ mask;
        if (@reduce(.Or, actual ^ wanted) != 0) {
            inline for (0..4) |lane| {
                if (actual[lane] != wanted[lane]) {
                    expected.* = wanted[lane];
                    found.* = actual[lane];
                    return index * @sizeOf(Vector) + lane * @sizeOf(u64);
                }
            }
            unreachable;
        }
        value +%= step;
    }
    return @import("std").math.maxInt(usize);
}
