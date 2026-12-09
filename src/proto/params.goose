namespace pg;

// Typed parameters for the extended protocol. Every value is sent in text format, so a parameter is its text plus a type
// OID that tells the server how to read it (0 lets the server decide). `Params` has fixed capacity so it can live inside
// a connection; the `add_*` functions return false when it is full and leave it unchanged.

// The most parameters one statement takes (the protocol counts them in 16 bits).
let MAX_PARAMS: i64 = 65535;
// The most text bytes all the parameters of one statement take together.
let PARAM_BYTES: i64 = 16777216;

// Type OIDs of the built-in types the typed parameter and result helpers know.
let OID_BOOL: u32 = 16;
// The type OID of bytea.
let OID_BYTEA: u32 = 17;
// The type OID of bigint.
let OID_INT8: u32 = 20;
// The type OID of smallint.
let OID_INT2: u32 = 21;
// The type OID of integer.
let OID_INT4: u32 = 23;
// The type OID of text.
let OID_TEXT: u32 = 25;
// The type OID of real.
let OID_FLOAT4: u32 = 700;
// The type OID of double precision.
let OID_FLOAT8: u32 = 701;
// The type OID of varchar.
let OID_VARCHAR: u32 = 1043;
// The type OID of numeric.
let OID_NUMERIC: u32 = 1700;
// The type OID of timestamptz.
let OID_TIMESTAMPTZ: u32 = 1184;

// The parameters of the next statement, kept in one buffer as records: the type OID and the size (-1 for NULL) as two
// 32-bit big-endian numbers, then the text. The buffer grows as parameters are added.
struct Params { count: i64, len: i64, buf: Run }

// Forgets every parameter (the buffer is kept).
fn params_clear(p: Params&) {
    p.count = 0;
    p.len = 0;
}

// Gives the buffer back to the pool.
fn params_free(p: Params&) {
    run_free(p.buf);
    p.count = 0;
    p.len = 0;
}

// Appends a record header and room for `size` bytes of text. False, and nothing added, at the limits.
fn detail_params_open(p: Params&, oid: u32, size: i64) -> bool {
    let room = if size > 0 { size } else { 0 };
    if p.count >= MAX_PARAMS || p.len - 8 * p.count + room > PARAM_BYTES { return false; }
    run_reserve(p.buf, p.len + 8 + room);
    let b = run_bytes(p.buf);
    let o: i64 = oid;
    b[p.len] = (o >> 24) as! u8;
    b[p.len + 1] = (o >> 16) as! u8;
    b[p.len + 2] = (o >> 8) as! u8;
    b[p.len + 3] = o as! u8;
    return true;
}

// Fills in the size of the record `detail_params_open` started and counts it.
fn detail_params_close(p: Params&, size: i64) {
    let b = run_bytes(p.buf);
    b[p.len + 4] = (size >> 24) as! u8;
    b[p.len + 5] = (size >> 16) as! u8;
    b[p.len + 6] = (size >> 8) as! u8;
    b[p.len + 7] = size as! u8;
    p.len += 8 + (if size > 0 { size } else { 0 });
    p.count++;
}

// Adds a text parameter (type `text`).
fn add_text(p: Params&, s: const u8[:]) -> bool {
    return add_typed(p, OID_TEXT, s);
}

// Adds a parameter given as text with an explicit type OID, such as `OID_NUMERIC` or `OID_TIMESTAMPTZ`; the server
// parses the text. Pass 0 to let the server infer the type from the statement.
fn add_typed(p: Params&, oid: u32, s: const u8[:]) -> bool {
    if !detail_params_open(p, oid, s.len) { return false; }
    if s.len > 0 { copy_from(run_bytes(p.buf)[p.len + 8..p.len + 8 + s.len], s); }
    detail_params_close(p, s.len);
    return true;
}

// Adds a NULL.
fn add_null(p: Params&) -> bool {
    if !detail_params_open(p, 0, 0) { return false; }
    detail_params_close(p, -1);
    return true;
}

// Writes the decimal text of `v` at `at` in `b` and returns its length.
fn detail_put_decimal(b: u8[:], at: i64, v: i64) -> i64 {
    if v == 0 {
        b[at] = '0';
        return 1;
    }
    var digits: u8[20] = [0; 20];
    var n = 0;
    var m: u64 = if v < 0 { 0 - (v as! u64) } else { v as u64 };
    while m > 0 {
        digits[n] = ('0' + (m % 10) as! u8);
        m /= 10;
        n++;
    }
    var o = at;
    if v < 0 {
        b[o] = '-';
        o++;
    }
    while n > 0 {
        n--;
        b[o] = digits[n];
        o++;
    }
    return o - at;
}

// Adds a 64-bit integer (type `int8`).
fn add_i64(p: Params&, v: i64) -> bool {
    if !detail_params_open(p, OID_INT8, 20) { return false; }
    let n = detail_put_decimal(run_bytes(p.buf), p.len + 8, v);
    detail_params_close(p, n);
    return true;
}

// Adds a 32-bit integer (type `int4`).
fn add_i32(p: Params&, v: i32) -> bool {
    if !detail_params_open(p, OID_INT4, 11) { return false; }
    let n = detail_put_decimal(run_bytes(p.buf), p.len + 8, v);
    detail_params_close(p, n);
    return true;
}

// Adds a boolean (type `bool`).
fn add_bool(p: Params&, v: bool) -> bool {
    return add_typed(p, OID_BOOL, if v { "t" } else { "f" });
}

// Adds a 64-bit float (type `float8`), as its shortest text that reads back exactly. NaN and the infinities use
// PostgreSQL's spellings.
fn add_f64(p: Params&, v: f64) -> bool {
    var text: u8[..40] = [];
    if v != v {
        text.append("NaN");
    } else if v > 1.7976931348623157e308 {
        text.append("Infinity");
    } else if v < -1.7976931348623157e308 {
        text.append("-Infinity");
    } else {
        format(text, v);
    }
    return add_typed(p, OID_FLOAT8, text[..]);
}

// Adds binary data (type `bytea`) as PostgreSQL's hex text form, two digits per byte.
fn add_bytes(p: Params&, bytes: const u8[:]) -> bool {
    if !detail_params_open(p, OID_BYTEA, 2 + bytes.len * 2) { return false; }
    let b = run_bytes(p.buf);
    var o = p.len + 8;
    let digits = "0123456789abcdef";
    b[o] = '\\';
    b[o + 1] = 'x';
    o += 2;
    for x in bytes {
        b[o] = digits[x >> 4];
        b[o + 1] = digits[x & 15];
        o += 2;
    }
    detail_params_close(p, o - (p.len + 8));
    return true;
}

// The size in bytes of the Parse, Bind, Describe, Execute and Sync messages for `sql` and `p`, so a caller can check it
// against a limit before encoding.
fn extended_size(sql: const u8[:], p: const Params&) -> i64 {
    // Parse: kind, length, name, sql, count, oids. Bind: kind, length, portal, statement, format count (one code),
    // parameter count, values, result format count (one code). Describe, Execute and Sync.
    var n = 1 + 4 + 1 + sql.len + 1 + 2 + 4 * p.count;
    n += 1 + 4 + 1 + 1 + 2 + 2 + 2 + 2 + 2;
    n += 4 * p.count + (p.len - 8 * p.count);
    n += 7 + 10 + 5;
    return n;
}

// Appends the Parse message for the unnamed statement: the SQL text and the type OID of each parameter.
fn parse_message<B>(out: B&, sql: const u8[:], p: const Params&) {
    parse_named_message(out, "", sql, p);
}

// Appends the Parse message for the statement called `name` (empty: the unnamed statement).
fn parse_named_message<B>(out: B&, name: const u8[:], sql: const u8[:], p: const Params&) {
    let at = detail_begin(out, 'P');
    detail_put_cstr(out, name);
    detail_put_cstr(out, sql);
    detail_put_i16(out, p.count);
    let b = run_bytes(p.buf);
    var o = 0;
    for i in p.count {
        detail_put_i32(out, detail_be32(b, o) as i64);
        let size = get_i32(b, o + 4);
        o += 8 + (if size > 0 { size } else { 0 });
    }
    detail_end(out, at, true);
}

// Appends the Bind message that makes the unnamed portal from the unnamed statement: all parameters in text format, all
// results asked for in text format.
fn bind_message<B>(out: B&, p: const Params&) {
    bind_named_message(out, "", p);
}

// As `bind_message`, for the statement called `name` that an earlier Parse made.
fn bind_named_message<B>(out: B&, name: const u8[:], p: const Params&) {
    let at = detail_begin(out, 'B');
    detail_put_cstr(out, "");
    detail_put_cstr(out, name);
    detail_put_i16(out, 1);
    detail_put_i16(out, 0);
    detail_put_i16(out, p.count);
    let b = run_bytes(p.buf);
    var o = 0;
    for i in p.count {
        let size = get_i32(b, o + 4);
        detail_put_i32(out, size);
        if size > 0 { detail_put_text(out, b[o + 8..o + 8 + size]); }
        o += 8 + (if size > 0 { size } else { 0 });
    }
    detail_put_i16(out, 1);
    detail_put_i16(out, 0);
    detail_end(out, at, true);
}
