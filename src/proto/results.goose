namespace pg;
import std;

// A result set held in fixed storage, filled from RowDescription and DataRow bodies. Cell text is copied out of the
// receive buffer, so a result stays valid while the connection reads on. Limits are constants; a result that does not
// fit is marked truncated and the rows that fit stay.

// The most columns in a result set.
let MAX_COLUMNS: i64 = 64;
// The most cells (rows times columns) a result set holds.
let MAX_CELLS: i64 = 4096;
// The most bytes of cell text and column names a result set holds.
let RESULT_BYTES: i64 = 65536;
// The most bytes of column names a result keeps.
let NAME_BYTES: i64 = 1024;

// A column of a result set: its name (a range of the name store), the type and the table it came from.
struct Column { name_at: i32, name_len: i32, type_oid: u32, table_oid: u32, attribute: i16 }

// Where a cell's text sits in the data store, and its length; -1 marks NULL.
struct Cell { at: i32, size: i32 }

// What `results_*` functions say about the message body they were given.
enum Decode {
    // The body was read and stored.
    Ok,
    // The body is malformed: too short, a negative or oversized count, a missing zero byte.
    Malformed,
    // The result store is full. The rows already stored stay.
    Full,
}

// The rows of one statement's answer.
struct Results {
    columns:     i64,
    rows:        i64,
    truncated:   bool,
    column_info: Column[..64],
    names:       u8[..1024],
    cells:       Cell[..4096],
    data:        u8[..65536],
}

// Empties the result set.
fn results_clear(r: Results&) {
    r.columns = 0;
    r.rows = 0;
    r.truncated = false;
    r.column_info.clear();
    r.names.clear();
    r.cells.clear();
    r.data.clear();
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
        let name_len = end - at;
        if end + 1 + 18 > body.len { return Decode.Malformed; }
        if r.names.len + name_len > NAME_BYTES { return Decode.Full; }
        let name_at = r.names.len;
        for k in name_len { r.names.push(body[at + k]); }
        let p = end + 1;
        r.column_info.push(Column {
            name_at:  name_at as! i32, name_len: name_len as! i32,
            type_oid: detail_be32(body, p + 6), table_oid: detail_be32(body, p), attribute: get_i16(body, p + 4) as! i16,
        });
        at = p + 18;
    }
    if at != body.len { return Decode.Malformed; }
    r.columns = count;
    return Decode.Ok;
}

// Reads a DataRow body ('D') and stores its cells. The row must have as many columns as the description.
fn results_row(r: Results&, body: const u8[:]) -> Decode {
    if r.truncated { return Decode.Full; }
    if body.len < 2 { return Decode.Malformed; }
    let count = get_i16(body, 0);
    if count != r.columns { return Decode.Malformed; }
    // First check the whole row is well formed and fits, so a bad or oversized row is not half stored.
    var at = 2;
    var bytes = 0;
    for i in count {
        if at + 4 > body.len { return Decode.Malformed; }
        let size = get_i32(body, at);
        at += 4;
        if size < -1 { return Decode.Malformed; }
        if size > 0 {
            if at + size > body.len { return Decode.Malformed; }
            at += size;
            bytes += size;
        }
    }
    if at != body.len { return Decode.Malformed; }
    if r.cells.len + count > MAX_CELLS || r.data.len + bytes > RESULT_BYTES {
        r.truncated = true;
        return Decode.Full;
    }
    at = 2;
    for i in count {
        let size = get_i32(body, at);
        at += 4;
        if size < 0 {
            r.cells.push(Cell { at: r.data.len as! i32, size: -1 });
        } else {
            r.cells.push(Cell { at: r.data.len as! i32, size: size as! i32 });
            for k in size { r.data.push(body[at + k]); }
            at += size;
        }
    }
    r.rows++;
    return Decode.Ok;
}

// The name of column `col`.
fn column_name(r: Results&, col: i64) -> const u8[:] {
    let c = r.column_info[col];
    let at: i64 = c.name_at;
    let n:  i64 = c.name_len;
    return r.names[at..at + n];
}

// The index of the column called `name`, or -1.
fn column_index(r: Results&, name: const u8[:]) -> i64 {
    for i in r.columns {
        if column_name(r, i) == name { return i; }
    }
    return -1;
}

// True when the cell is NULL.
fn is_null(r: Results&, row: i64, col: i64) -> bool {
    return r.cells[row * r.columns + col].size < 0;
}

// The text of a cell (empty for NULL; check `is_null`). The text stays valid until the result set is cleared or refilled.
fn cell_text(r: Results&, row: i64, col: i64) -> const u8[:] {
    let c = r.cells[row * r.columns + col];
    if c.size < 0 { return r.data[0..0]; }
    let at: i64 = c.at;
    let n:  i64 = c.size;
    return r.data[at..at + n];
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
