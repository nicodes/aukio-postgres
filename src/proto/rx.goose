namespace pg;

// The receive buffer of a connection: bytes read from the socket that have not been taken apart into messages yet. It
// holds whole messages, so the largest message the client accepts is its size. It never waits; the connection layer reads
// socket bytes into `rx_space` and reports how many arrived with `rx_filled`.

// The size of a receive buffer, and so the largest backend message the client accepts (kind byte included).
let RX_BYTES: i64 = 32768;

// Bytes received and not yet consumed are `data[start..end]`.
struct Rx { data: u8[32768], start: i64, end: i64 }

// Forgets everything received.
fn rx_clear(r: Rx&) {
    r.start = 0;
    r.end = 0;
}

// Moves the unconsumed bytes to the front so the free space at the end is as large as it can be.
fn rx_compact(r: Rx&) {
    if r.start == 0 { return; }
    let n = r.end - r.start;
    for i in n { r.data[i] = r.data[r.start + i]; }
    r.start = 0;
    r.end = n;
}

// The free space at the end of the buffer, for a read to fill. Call `rx_compact` first. An empty slice means the buffer
// is full of one message that is not complete, which `rx_next` reports as too large before it comes to that.
fn rx_space(r: Rx&) -> u8[:] {
    return r.data[r.end..];
}

// Records that a read put `n` bytes at the start of the space.
fn rx_filled(r: Rx&, n: i64) {
    assert(n >= 0 && r.end + n <= RX_BYTES);
    r.end += n;
}

// Says whether a whole message is waiting. When it is `Complete`, `rx_body` gives its body and `rx_consume` removes it.
fn rx_next(r: Rx&) -> Frame {
    return frame(r.data[r.start..r.end], RX_BYTES);
}

// The body of the complete message `f` at the start of the buffer. Valid until the next `rx_compact` or `rx_consume`.
fn rx_body(r: Rx&, f: Frame) -> const u8[:] {
    return r.data[r.start + 5..r.start + f.size];
}

// Removes the complete message `f` from the start of the buffer.
fn rx_consume(r: Rx&, f: Frame) {
    r.start += f.size;
    if r.start == r.end {
        r.start = 0;
        r.end = 0;
    }
}
