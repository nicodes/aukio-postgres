namespace pg;

// Typed parameters for the extended protocol. Every value is sent in text format, so a parameter is its text plus a type
// OID that tells the server how to read it (0 lets the server decide). `Params` has fixed capacity so it can live inside
// a connection; the `add_*` functions return false when it is full and leave it unchanged.

// The most parameters one statement takes here.
let MAX_PARAMS: i64 = 32;
// The most text bytes all the parameters of one statement take together.
let PARAM_BYTES: i64 = 8192;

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

// The parameters of the next statement.
struct Params {
    count:  i64,
    oids:   u32[..32],
    starts: i32[..32],
    sizes:  i32[..32],
    data:   u8[..8192],
}

// Forgets every parameter.
fn params_clear(p: Params&) {
    p.count = 0;
    p.oids.clear();
    p.starts.clear();
    p.sizes.clear();
    p.data.clear();
}

fn detail_params_open(p: Params&, oid: u32, size: i64) -> bool {
    return p.count < MAX_PARAMS && p.data.len + size <= PARAM_BYTES;
}

fn detail_params_close(p: Params&, oid: u32, start: i64, size: i64) {
    p.oids.push(oid);
    p.starts.push(start as! i32);
    p.sizes.push(size as! i32);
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
    let start = p.data.len;
    for b in s { p.data.push(b); }
    detail_params_close(p, oid, start, s.len);
    return true;
}

// Adds a NULL.
fn add_null(p: Params&) -> bool {
    if p.count >= MAX_PARAMS { return false; }
    detail_params_close(p, 0, p.data.len, -1);
    return true;
}

// Appends the decimal text of `v`.
fn detail_put_decimal(out: u8[..8192]&, v: i64) {
    if v == 0 {
        out.push('0');
        return;
    }
    var digits: u8[20] = [0; 20];
    var n = 0;
    var m: u64 = if v < 0 { 0 - (v as! u64) } else { v as u64 };
    while m > 0 {
        digits[n] = ('0' + (m % 10) as! u8);
        m /= 10;
        n++;
    }
    if v < 0 { out.push('-'); }
    while n > 0 {
        n--;
        out.push(digits[n]);
    }
}

// Adds a 64-bit integer (type `int8`).
fn add_i64(p: Params&, v: i64) -> bool {
    if !detail_params_open(p, OID_INT8, 20) { return false; }
    let start = p.data.len;
    detail_put_decimal(p.data, v);
    detail_params_close(p, OID_INT8, start, p.data.len - start);
    return true;
}

// Adds a 32-bit integer (type `int4`).
fn add_i32(p: Params&, v: i32) -> bool {
    if !detail_params_open(p, OID_INT4, 11) { return false; }
    let start = p.data.len;
    detail_put_decimal(p.data, v);
    detail_params_close(p, OID_INT4, start, p.data.len - start);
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
    let start = p.data.len;
    let digits = "0123456789abcdef";
    p.data.push('\\');
    p.data.push('x');
    for b in bytes {
        p.data.push(digits[b >> 4]);
        p.data.push(digits[b & 15]);
    }
    detail_params_close(p, OID_BYTEA, start, p.data.len - start);
    return true;
}

// The size in bytes of the Parse, Bind, Describe, Execute and Sync messages for `sql` and `p`, so a caller with a limited
// buffer can check them before encoding.
fn extended_size(sql: const u8[:], p: const Params&) -> i64 {
    // Parse: kind, length, name, sql, count, oids. Bind: kind, length, portal, statement, format count (one code),
    // parameter count, values, result format count (one code). Describe, Execute and Sync.
    var n = 1 + 4 + 1 + sql.len + 1 + 2 + 4 * p.count;
    n += 1 + 4 + 1 + 1 + 2 + 2 + 2 + 2 + 2;
    for i in p.count {
        n += 4;
        if p.sizes[i] > 0 { n += p.sizes[i]; }
    }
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
    for i in p.count { detail_put_i32(out, p.oids[i] as i64); }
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
    for i in p.count {
        let size = p.sizes[i] as i64;
        detail_put_i32(out, size);
        if size > 0 {
            let start = p.starts[i] as i64;
            detail_put_text(out, p.data[start..start + size]);
        }
    }
    detail_put_i16(out, 1);
    detail_put_i16(out, 0);
    detail_end(out, at, true);
}
