namespace pg;
import std;

// A result set held in connection memory, filled from RowDescription and DataRow bodies. The RowDescription body and the
// DataRow bodies are kept as received, in two buffers that grow with the result, and one 32-bit table says where each
// cell starts, so a cell is found without walking the row. Cell text is copied out of the receive buffer, so a result
// stays valid while the connection reads on. A result is limited to `RESULT_BYTES` of row data (changeable per connection
// with `pg::result_limit`); a result that does not fit is marked truncated and the rows that fit stay.

// The most columns in a result set (PostgreSQL's own limit is 1664).
let MAX_COLUMNS: i64 = 1664;
// The default most bytes of row data (the DataRow bodies, cell sizes included) a result set holds.
let RESULT_BYTES: i64 = 268435456;

// What `results_*` functions say about the message body they were given.
enum Decode {
    // The body was read and stored.
    Ok,
    // The body is malformed: too short, a negative or oversized count, a missing zero byte.
    Malformed,
    // The result store is full. The rows already stored stay.
    Full,
}

// The rows of one statement's answer. `desc` holds the RowDescription body (`desc_len` bytes), `data` the DataRow bodies
// back to back (`data_len` bytes), and `cells` the offset in `data` of the size field of every cell, row after row.
struct Results {
    columns:   i64,
    rows:      i64,
    truncated: bool,
    // The most bytes of row data to hold; 0 means `RESULT_BYTES`.
    limit:    i64,
    desc:     Run,
    desc_len: i64,
    data:     Run,
    data_len: i64,
    cells:    Run32,
    ncells:   i64,
}

// Empties the result set (the buffers are kept for the next result).
fn results_clear(r: Results&) {
    r.columns = 0;
    r.rows = 0;
    r.truncated = false;
    r.desc_len = 0;
    r.data_len = 0;
    r.ncells = 0;
}

// Empties the rows and keeps the columns, for the next batch of a cursor (the server describes the columns only once).
fn results_clear_rows(r: Results&) {
    r.rows = 0;
    r.truncated = false;
    r.data_len = 0;
    r.ncells = 0;
}

// Empties the result set and gives its buffers back to the pool.
fn results_free(r: Results&) {
    results_clear(r);
    run_free(r.desc);
    run_free(r.data);
    run32_free(r.cells);
}

// The bytes of buffers the result set holds, in use or not.
fn results_held(r: Results&) -> i64 {
    return r.desc.cap + r.data.cap + r.cells.cap * 4;
}

// Reads a RowDescription body ('T'): the column count, then for each column its name and six fixed fields. Replaces any
// earlier columns and rows; when the body cannot be stored the result set is left empty.
fn results_columns(r: Results&, body: const u8[:]) -> Decode {
    let d = detail_columns(r, body);
    if d != Decode.Ok { results_clear(r); }
    return d;
}

fn detail_columns(r: Results&, body: const u8[:]) -> Decode {
    results_clear(r);
    if body.len < 2 { return Decode.Malformed; }
    let count = get_i16(body, 0);
    if count < 0 { return Decode.Malformed; }
    if count > MAX_COLUMNS { return Decode.Full; }
    var at = 2;
    for i in count {
        let end = find_zero(body, at);
        if end < 0 { return Decode.Malformed; }
        if end + 1 + 18 > body.len { return Decode.Malformed; }
        at = end + 1 + 18;
    }
    if at != body.len { return Decode.Malformed; }
    r.desc_len = run_set(r.desc, body);
    r.columns = count;
    return Decode.Ok;
}

// Reads a DataRow body ('D') and stores it. The row must have as many columns as the description.
fn results_row(r: Results&, body: const u8[:]) -> Decode {
    if r.truncated { return Decode.Full; }
    if body.len < 2 { return Decode.Malformed; }
    let count = get_i16(body, 0);
    if count != r.columns { return Decode.Malformed; }
    // Check the whole row is well formed while writing where its cells start, so a bad or oversized row is not half stored:
    // nothing counts until the end.
    run32_reserve(r.cells, r.ncells + count);
    let cells = run32_entries(r.cells);
    let base = r.data_len;
    var at = 2;
    for i in count {
        if at + 4 > body.len { return Decode.Malformed; }
        let size = get_i32(body, at);
        if size < -1 { return Decode.Malformed; }
        cells[r.ncells + i] = (base + at) as! i32;
        at += 4;
        if size > 0 {
            if at + size > body.len { return Decode.Malformed; }
            at += size;
        }
    }
    if at != body.len { return Decode.Malformed; }
    let limit = if r.limit > 0 { r.limit } else { RESULT_BYTES };
    if base + body.len > limit {
        r.truncated = true;
        return Decode.Full;
    }
    run_reserve(r.data, base + body.len);
    copy_from(run_bytes(r.data)[base..base + body.len], body);
    r.data_len = base + body.len;
    r.ncells += count;
    r.rows++;
    return Decode.Ok;
}

// The offset in `desc` of the name of column `col`.
fn detail_column_at(r: Results&, col: i64) -> i64 {
    let b = run_bytes(r.desc);
    var at = 2;
    for _ in col { at = find_zero(b, at) + 1 + 18; }
    return at;
}

// The name of column `col`.
fn column_name(r: Results&, col: i64) -> const u8[:] {
    let b = run_bytes(r.desc)[0..r.desc_len];
    let at = detail_column_at(r, col);
    return b[at..find_zero(b, at)];
}

// The type OID of column `col`.
fn column_type_oid(r: Results&, col: i64) -> u32 {
    let b = run_bytes(r.desc)[0..r.desc_len];
    let end = find_zero(b, detail_column_at(r, col));
    return detail_be32(b, end + 1 + 6);
}

// The OID of the table column `col` came from, 0 when it is not a table column.
fn column_table_oid(r: Results&, col: i64) -> u32 {
    let b = run_bytes(r.desc)[0..r.desc_len];
    let end = find_zero(b, detail_column_at(r, col));
    return detail_be32(b, end + 1);
}

// The index of the column called `name`, or -1.
fn column_index(r: Results&, name: const u8[:]) -> i64 {
    let b = run_bytes(r.desc)[0..r.desc_len];
    var at = 2;
    for i in r.columns {
        let end = find_zero(b, at);
        if b[at..end] == name { return i; }
        at = end + 1 + 18;
    }
    return -1;
}

// The offset in `data` of the size field of a cell.
fn detail_cell_at(r: Results&, row: i64, col: i64) -> i64 {
    return run32_entries(r.cells)[row * r.columns + col];
}

// True when the cell is NULL.
fn is_null(r: Results&, row: i64, col: i64) -> bool {
    return get_i32(run_bytes(r.data), detail_cell_at(r, row, col)) < 0;
}

// The text of a cell (empty for NULL; check `is_null`). The text stays valid until the result set is cleared or refilled.
fn cell_text(r: Results&, row: i64, col: i64) -> const u8[:] {
    let d = run_bytes(r.data);
    let at = detail_cell_at(r, row, col);
    let n = get_i32(d, at);
    if n < 0 { return d[0..0]; }
    return d[at + 4..at + 4 + n];
}

// Reads a cell as a signed 64-bit integer. False for NULL, for text that is not a plain decimal integer, or for a
// value that does not fit.
fn cell_i64(r: Results&, row: i64, col: i64) -> i64, bool {
    if is_null(r, row, col) { return 0, false; }
    return parse_i64(cell_text(r, row, col));
}

// Reads a cell as a boolean: `t` or `f`, as PostgreSQL prints `bool`.
fn cell_bool(r: Results&, row: i64, col: i64) -> bool, bool {
    if is_null(r, row, col) { return false, false; }
    return parse_bool(cell_text(r, row, col));
}

// Reads a cell as a 64-bit float.
fn cell_f64(r: Results&, row: i64, col: i64) -> f64, bool {
    if is_null(r, row, col) { return 0.0, false; }
    return parse_f64(cell_text(r, row, col));
}

// Parses an optionally signed plain decimal integer. False on anything else, including an empty text or overflow.
fn parse_i64(s: const u8[:]) -> i64, bool {
    return parse_int(s);
}

// Parses `t` or `f`, as PostgreSQL prints `bool`. False for anything else.
fn parse_bool(s: const u8[:]) -> bool, bool {
    if s == "t" { return true, true; }
    if s == "f" { return false, true; }
    return false, false;
}

// Parses a float as PostgreSQL prints one: decimal with an optional fraction and exponent, correctly rounded, or `NaN`,
// `Infinity`, `-Infinity`.
fn parse_f64(s: const u8[:]) -> f64, bool {
    if s == "NaN" { return 0.0 / 0.0, true; }
    if s == "Infinity" { return 1.0 / 0.0, true; }
    if s == "-Infinity" { return -1.0 / 0.0, true; }
    return parse_flt(s);
}

// Decodes a `bytea` cell in PostgreSQL's hex form (`\x` and pairs of hex digits) into `out`. False when the text is not
// that form; `out` is untouched then.
fn decode_hex_bytes(text: const u8[:], out: u8[>..]&) -> bool {
    if text.len < 2 || text[0] != '\\' || text[1] != 'x' || text.len % 2 != 0 { return false; }
    for i in 2..text.len {
        let c = text[i];
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) { return false; }
    }
    var i = 2;
    while i < text.len {
        out.push((detail_hex_value(text[i]) << 4) | detail_hex_value(text[i + 1]));
        i += 2;
    }
    return true;
}

fn detail_hex_value(c: u8) -> u8 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    return c - 'A' + 10;
}

// The row count at the end of a CommandComplete tag: the number after the last space, as in `INSERT 0 3` or `UPDATE 2`.
// -1 when the tag has none (`BEGIN`, `CREATE TABLE`).
fn tag_rows(tag: const u8[:]) -> i64 {
    var last = -1;
    for i in tag.len {
        if tag[i] == ' ' { last = i; }
    }
    if last < 0 { return -1; }
    let n, ok = parse_i64(tag[last + 1..]);
    return if ok { n } else { -1 };
}
