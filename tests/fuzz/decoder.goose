// Fuzzes the message decoder: valid messages are mutated at random and random bytes are fed through the framer, every
// body decoder and the SCRAM parser, over many seeds. Nothing may abort or leave a result set inconsistent, and the
// receive buffer must cut a stream into the same messages whatever the size of the reads. A failing run is reproduced by
// its seed.
import aukio from "github.com/nicodes/aukio@v0.2.0";
import aukio_postgres from "../..";
import platform.aukio;
import support from "../support";

var state: u64 = 1;
// What the run reached, so a fuzzer that stops exercising the decoders fails.
var framed:     i64 = 0;
var columns_ok: i64 = 0;
var rows_ok:    i64 = 0;
var errors_ok:  i64 = 0;
var scram_ok:   i64 = 0;

fn next() -> u64 {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return state * 2685821657736338717;
}

fn below(n: i64) -> i64 { return (next() >> 33) as i64 % n; }

fn from_hex(text: const u8[:], out: u8[>..]&) {
    var i = 0;
    while i < text.len {
        let a = if text[i] <= '9' { text[i] - '0' } else { text[i] - 'a' + 10 };
        let b = if text[i + 1] <= '9' { text[i + 1] - '0' } else { text[i + 1] - 'a' + 10 };
        out.push((a << 4) | b);
        i += 2;
    }
}

let CORPUS: const u8[:] = """
    54000000320002696400000040000001000000140008ffffffff00006e616d650000004000000200000019ffffffffffff0000
    44000000120002000000013100000003616461
    44000000100002000000023232ffffffff
    4500000035534552524f5200564552524f5200433233353035004d6475706c6963617465206b657900447468652064657461696c0000
    4e0000001753574152004d6f6f700043303030303000
    520000000c0000000501020304
    52000000170000000a534352414d2d5348412d3235360000
    520000000800000000
    4b0000000c000004d2fffffffb
    5a0000000554
    430000000f494e5345525420302031
    3100000004
    32000000043300000004
    6e00000004
    7300000004
    490000000474000000060001000000140000
    52000000400000000b723d724f70724e476677456265525767624e456b714f78782c733d5732325a614a30534e5937736f457355456a623667513d3d2c693d3634
    52000000360000000c763d36727269545242693233577052522f777475702b6d4d68555a556e2f6442356e4c544a52736a6c393547343d
    """;
let CORPUS_SIZE: i64 = 18;

fn corpus_message(i: i64) -> u8[>..] {
    var m: u8[>..] = [];
    let lines = split(CORPUS, '\n');
    from_hex(lines[i], m);
    return m;
}

// Mutates `m` in place a few times: flip bits, overwrite a byte, change the length field, cut, extend.
fn mutate(m: u8[>..]&) {
    let rounds = 1 + below(6);
    for _ in rounds {
        if m.len == 0 { m.push(below(256) as! u8); continue; }
        let kind = below(7);
        if kind == 0 { m[below(m.len)] ^= (1 << below(8)) as! u8; }
        else if kind == 1 { m[below(m.len)] = below(256) as! u8; }
        else if kind == 2 { m[below(m.len)] = 0xff; }
        else if kind == 3 && m.len > 1 { m.pop(); }
        else if kind == 4 { m.push(below(256) as! u8); }
        else if kind == 5 && m.len >= 5 { m[1 + below(4)] = below(256) as! u8; }
        else if m.len > 0 { m[below(m.len)] = 0; }
    }
}

var results = pg::Results { .. };
var scram_state = pg::Scram { .. };

fn consistent() {
    assert(results.columns >= 0 && results.columns <= pg::MAX_COLUMNS);
    assert(results.rows >= 0);
    assert(results.column_info.len == results.columns || results.column_info.len == 0);
    assert(results.cells.len == results.rows * results.columns);
    assert(results.data.len <= pg::RESULT_BYTES);
    for r in results.rows {
        for c in results.columns {
            let t = pg::cell_text(results, r, c);
            if pg::is_null(results, r, c) { assert(t.len == 0); }
            let n, ok = pg::cell_i64(results, r, c);
            let b, bok = pg::cell_bool(results, r, c);
            let f, fok = pg::cell_f64(results, r, c);
        }
    }
    for c in results.columns { let name = pg::column_name(results, c); assert(name.len >= 0); }
}

// Gives one complete message to every decoder that could see it, as the connection layer does by kind, and also to the
// decoders it would not choose, because a hostile server picks the kind.
fn decode_everything(body: const u8[:]) {
    let d2 = pg::results_row(results, body);
    if d2 == pg::Decode.Ok { rows_ok++; }
    consistent();
    let d1 = pg::results_columns(results, body);
    if d1 == pg::Decode.Ok { columns_ok++; }
    consistent();
    for code in 256 { let t, ok = pg::error_field(body, code as! u8); }
    let valid = pg::error_body_valid(body);
    if valid { errors_ok++; }
    let a, aok = pg::parse_auth(body);
    if body.len >= 4 { let o = pg::sasl_offers(body[4..], "SCRAM-SHA-256"); }
    let k, kok = pg::parse_backend_key(body);
    let z, zok = pg::parse_ready(body);
    let n = pg::tag_rows(body);
    let i, iok = pg::parse_i64(body);
    let f, fok = pg::parse_f64(body);
    let bl, blok = pg::parse_bool(body);
    var raw: u8[>..] = [];
    let h = pg::decode_hex_bytes(body, raw);
    var out: u8[>..] = [];
    // The SCRAM parser sees the body as a server-first message and as a server-final one.
    scram_state.nonce.clear();
    scram_state.nonce.append("rOprNGfwEbeRWgbNEkqO");
    scram_state.first_bare.clear();
    scram_state.first_bare.append("n=,r=rOprNGfwEbeRWgbNEkqO");
    let s1 = pg::scram_continue(scram_state, "pencil", body, out);
    let s2 = pg::scram_finish(scram_state, body);
    if s1 || s2 { scram_ok++; }
    if body.len >= 4 {
        out.clear();
        let s3 = pg::scram_continue(scram_state, "pencil", body[4..], out);
        let s4 = pg::scram_finish(scram_state, body[4..]);
        if s3 { scram_ok++; }
    }
}

// Decodes every message at the start of `bytes` the way the receive buffer would see a stream.
fn walk(bytes: const u8[:]) -> i64 {
    var at = 0;
    var count = 0;
    while at < bytes.len {
        let f = pg::frame(bytes[at..], pg::RX_BYTES);
        if f.status != pg::FrameStatus.Complete { break; }
        decode_everything(bytes[at + 5..at + f.size]);
        framed++;
        at += f.size;
        count++;
    }
    return count;
}

// Feeds `stream` through the receive buffer in reads of random size and compares what it cuts out with `walk`: the same
// number of messages, the same kinds and sizes.
fn chunked(stream: const u8[:]) {
    var sizes: i64[>..] = [];
    var kinds: u8[>..]  = [];
    var at = 0;
    while at < stream.len {
        let f = pg::frame(stream[at..], pg::RX_BYTES);
        if f.status != pg::FrameStatus.Complete { break; }
        sizes.push(f.size);
        kinds.push(f.kind);
        at += f.size;
    }
    var rx = pg::Rx { .. };
    pg::rx_clear(rx);
    var fed = 0;
    var seen = 0;
    var stopped = false;
    while !stopped {
        let f = pg::rx_next(rx);
        if f.status == pg::FrameStatus.Complete {
            assert(seen < sizes.len);
            assert(f.size == sizes[seen] && f.kind == kinds[seen]);
            seen++;
            pg::rx_consume(rx, f);
            continue;
        }
        if f.status != pg::FrameStatus.Incomplete { stopped = true; break; }
        if fed >= stream.len { stopped = true; break; }
        pg::rx_compact(rx);
        let space = pg::rx_space(rx);
        assert(space.len > 0);
        var n = 1 + below(300);
        if n > space.len { n = space.len; }
        if n > stream.len - fed { n = stream.len - fed; }
        for i in n { space[i] = stream[fed + i]; }
        pg::rx_filled(rx, n);
        fed += n;
    }
    assert(seen == sizes.len);
}

fn one_seed(seed: i64) {
    state = (seed as u64) * 7919 + 12345;
    for _ in 10 { next(); }
    pg::results_clear(results);
    // Establish a description so rows have something to match, sometimes.
    if below(2) == 0 {
        let d = corpus_message(0);
        pg::results_columns(results, d[5..]);
    }
    var stream: u8[>..] = [];
    let messages = 1 + below(8);
    for _ in messages {
        var m = corpus_message(below(CORPUS_SIZE));
        if below(4) != 0 { mutate(m); }
        stream.append(m[..]);
        walk(m[..]);
    }
    // Random bytes too.
    var noise: u8[>..] = [];
    for _ in below(64) { noise.push(below(256) as! u8); }
    walk(noise[..]);
    walk(stream[..]);
    chunked(stream[..]);
    // A well-formed stream cut at every possible point still frames the same messages.
    var good: u8[>..] = [];
    for i in CORPUS_SIZE { let m = corpus_message(i); good.append(m[..]); }
    chunked(good[..]);
}

fn main() {
    var seeds = 20000;
    for seed in seeds { one_seed(seed); }
    assert(framed > seeds && columns_ok > 100 && rows_ok > 100 && errors_ok > 100);
    print("decoder fuzz: ", seeds, " seeds passed");
}
