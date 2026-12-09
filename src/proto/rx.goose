namespace pg;

// The receive buffer of a connection: bytes read from the socket that have not been taken apart into messages yet. It
// holds whole messages, so it grows to the size of the biggest message that arrives. It never waits; the connection layer
// reads socket bytes into `rx_space` and reports how many arrived with `rx_filled`.

// The largest backend message the client accepts (kind byte included): a single DataRow or error larger than this is
// refused. The buffer itself starts small and grows only as far as the messages need.
let RX_BYTES: i64 = 67108864;
// The size a receive buffer starts at.
let RX_START: i64 = 8192;
// The size a read that filled the whole buffer grows it to, at most: a long result is then read in chunks of this size.
let RX_STEADY: i64 = 32768;

// Bytes received and not yet consumed are the `start..end` bytes of `buf`.
struct Rx { buf: Run, start: i64, end: i64 }

// Forgets everything received (the buffer is kept).
fn rx_clear(r: Rx&) {
    r.start = 0;
    r.end = 0;
}

// Gives the buffer back to the pool.
fn rx_free(r: Rx&) {
    run_free(r.buf);
    r.start = 0;
    r.end = 0;
}

// Moves the unconsumed bytes to the front so the free space at the end is as large as it can be.
fn rx_compact(r: Rx&) {
    if r.start == 0 { return; }
    let n = r.end - r.start;
    if n > 0 {
        let b = run_bytes(r.buf);
        for i in n { b[i] = b[r.start + i]; }
    }
    r.start = 0;
    r.end = n;
}

// Makes sure the buffer can hold a message of `size` bytes (0: any message), compacting first.
fn rx_prepare(r: Rx&, size: i64) {
    rx_compact(r);
    var want = if r.buf.cap == 0 { RX_START } else { r.buf.cap };
    if size > want { want = size; }
    // A buffer that is completely full of one incomplete message needs room to grow even when the size is not known yet.
    if r.end >= want { want = r.end + 1; }
    run_reserve(r.buf, want);
}

// The free space at the end of the buffer, for a read to fill. Call `rx_prepare` first.
fn rx_space(r: Rx&) -> u8[:] {
    return run_bytes(r.buf)[r.end..];
}

// Records that a read put `n` bytes at the start of the space. A read that filled the buffer to the brim grows it (up to
// `RX_STEADY`), so a long result is read in larger pieces.
fn rx_filled(r: Rx&, n: i64) {
    assert(n >= 0 && r.end + n <= r.buf.cap);
    r.end += n;
    if r.end == r.buf.cap && r.start == 0 && r.buf.cap < RX_STEADY { run_reserve(r.buf, r.buf.cap * 2); }
}

// Says whether a whole message is waiting. When it is `Complete`, `rx_body` gives its body and `rx_consume` removes it.
fn rx_next(r: Rx&) -> Frame {
    return frame(run_bytes(r.buf)[r.start..r.end], RX_BYTES);
}

// The body of the complete message `f` at the start of the buffer. Valid until the next `rx_compact` or `rx_consume`.
fn rx_body(r: Rx&, f: Frame) -> const u8[:] {
    return run_bytes(r.buf)[r.start + 5..r.start + f.size];
}

// Removes the complete message `f` from the start of the buffer.
fn rx_consume(r: Rx&, f: Frame) {
    r.start += f.size;
    if r.start == r.end {
        r.start = 0;
        r.end = 0;
    }
}
