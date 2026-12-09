namespace pg;
import slice_pool;

// Where the buffers of every connection live. Goose has no heap, and a growable global or a large element of a global vector
// is touched in full when it is made, so a connection does not own buffers: it owns `Run`s, positions in two shared pools,
// and the pools hand out exactly what is asked for. A connection that runs only `SELECT 1` therefore holds about 10 KB, and
// one that reads a million rows holds what they take. The pools only grow (a freed run is reused by the next allocation,
// first fit), and a view into a pool stays valid while the pool grows, so a run can be read from while others are made.

// All byte buffers: receive and send buffers, SQL text, parameters, result data, error text.
var mem: slice_pool<u8> = slice_pool<u8> {};
// All 32-bit tables: the position of every cell of a result.
var mem32: slice_pool<i32> = slice_pool<i32> {};

// A byte buffer in `mem`: `cap` bytes from `at`. `cap` 0 is no buffer.
struct Run { at: i64, cap: i64 }

// A table in `mem32`: `cap` entries from `at`.
struct Run32 { at: i64, cap: i64 }

// The bytes of `r`.
fn run_bytes(r: Run) -> u8[:] {
    return mem.items[r.at..r.at + r.cap];
}

// Makes `r` hold at least `need` bytes, keeping what it holds. The new size is a power of two from 64, so a buffer that
// grows byte by byte is moved a few times.
fn run_reserve(r: Run&, need: i64) {
    if need <= r.cap { return; }
    var n = if r.cap == 0 { 64 } else { r.cap };
    while n < need { n *= 2; }
    if r.cap == 0 {
        let s = mem.alloc_slice(n);
        r.at = mem.items.range_index(s);
    } else {
        let s = mem.realloc_slice(run_bytes(r), n);
        r.at = mem.items.range_index(s);
    }
    r.cap = n;
}

// Gives the bytes of `r` back to the pool; `r` is empty afterwards.
fn run_free(r: Run&) {
    if r.cap > 0 { mem.free_slice(run_bytes(r)); }
    r.at = 0;
    r.cap = 0;
}

// The entries of `r`.
fn run32_entries(r: Run32) -> i32[:] {
    return mem32.items[r.at..r.at + r.cap];
}

// As `run_reserve`, for a 32-bit table.
fn run32_reserve(r: Run32&, need: i64) {
    if need <= r.cap { return; }
    var n = if r.cap == 0 { 16 } else { r.cap };
    while n < need { n *= 2; }
    if r.cap == 0 {
        let s = mem32.alloc_slice(n);
        r.at = mem32.items.range_index(s);
    } else {
        let s = mem32.realloc_slice(run32_entries(r), n);
        r.at = mem32.items.range_index(s);
    }
    r.cap = n;
}

// Gives the entries of `r` back to the pool.
fn run32_free(r: Run32&) {
    if r.cap > 0 { mem32.free_slice(run32_entries(r)); }
    r.at = 0;
    r.cap = 0;
}

// Returns the physical memory of every freed buffer to the operating system (the address range stays reserved). A busy
// server never needs it; call it after closing many connections or freeing a large result to bring the resident size
// down. False when the operating system refused.
fn trim_memory() -> bool {
    return mem.trim();
}

// Copies `text` into the front of `r`, growing it, and returns the length.
fn run_set(r: Run&, text: const u8[:]) -> i64 {
    run_reserve(r, text.len);
    if text.len > 0 { copy_from(run_bytes(r)[0..text.len], text); }
    return text.len;
}
