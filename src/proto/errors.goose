namespace pg;

// ErrorResponse and NoticeResponse bodies: a series of fields, each a one-byte code and a zero-terminated text, ended
// by a zero byte. The codes below are the ones the server documents; unknown codes are skipped.

// Field codes of an error or notice.
let FIELD_SEVERITY: u8 = 'S';
// The ErrorResponse field code for the severity, not localized.
let FIELD_SEVERITY_ENGLISH: u8 = 'V';
// The ErrorResponse field code for the SQLSTATE.
let FIELD_SQLSTATE: u8 = 'C';
// The ErrorResponse field code for the primary message.
let FIELD_MESSAGE: u8 = 'M';
// The ErrorResponse field code for the detail.
let FIELD_DETAIL: u8 = 'D';
// The ErrorResponse field code for the hint.
let FIELD_HINT: u8 = 'H';
// The ErrorResponse field code for the position in the statement.
let FIELD_POSITION: u8 = 'P';
// The ErrorResponse field code for the schema.
let FIELD_SCHEMA: u8 = 's';
// The ErrorResponse field code for the table.
let FIELD_TABLE: u8 = 't';
// The ErrorResponse field code for the column.
let FIELD_COLUMN: u8 = 'c';
// The ErrorResponse field code for the constraint.
let FIELD_CONSTRAINT: u8 = 'n';

// Looks for the field `code` in the body of an ErrorResponse or NoticeResponse. Returns its text and true, or an empty
// slice and false when it is absent or the body is malformed before it.
fn error_field(body: const u8[:], code: u8) -> const u8[:], bool {
    var at = 0;
    while at < body.len {
        let c = body[at];
        if c == 0 { return body[0..0], false; }
        let end = find_zero(body, at + 1);
        if end < 0 { return body[0..0], false; }
        if c == code { return body[at + 1..end], true; }
        at = end + 1;
    }
    return body[0..0], false;
}

// Checks that an error or notice body is well formed: fields ending in a zero byte that is the last byte.
fn error_body_valid(body: const u8[:]) -> bool {
    var at = 0;
    while at < body.len {
        if body[at] == 0 { return at == body.len - 1; }
        let end = find_zero(body, at + 1);
        if end < 0 { return false; }
        at = end + 1;
    }
    return false;
}

// Reads an `Authentication` message body ('R'): the request code, and for md5 the four-byte salt.
struct Auth { code: i64, salt: u8[4] }

// The authentication request codes the server sends in an 'R' message.
let AUTH_OK: i64 = 0;
// The authentication request code for a cleartext password.
let AUTH_CLEARTEXT: i64 = 3;
// The authentication request code for an md5 password.
let AUTH_MD5: i64 = 5;
// The authentication request code for the start of SASL.
let AUTH_SASL: i64 = 10;
// The authentication request code for a SASL server challenge.
let AUTH_SASL_CONTINUE: i64 = 11;
// The authentication request code for the final SASL message.
let AUTH_SASL_FINAL: i64 = 12;

// Decodes an 'R' body. False when it is shorter than its code requires. The data after the code of a SASL message is
// `body[4..]`.
fn parse_auth(body: const u8[:]) -> Auth, bool {
    var a = Auth { code: 0, salt: [0; 4] };
    if body.len < 4 { return a, false; }
    a.code = get_i32(body, 0);
    if a.code == AUTH_MD5 {
        if body.len != 8 { return a, false; }
        for i in 4 { a.salt[i] = body[4 + i]; }
    } else if a.code == AUTH_OK || a.code == AUTH_CLEARTEXT {
        if body.len != 4 { return a, false; }
    }
    return a, true;
}

// True when the SASL mechanism list in an AuthenticationSASL body (`body[4..]`) offers `name`.
fn sasl_offers(list: const u8[:], name: const u8[:]) -> bool {
    var at = 0;
    while at < list.len {
        if list[at] == 0 { return false; }
        let end = find_zero(list, at);
        if end < 0 { return false; }
        if list[at..end] == name { return true; }
        at = end + 1;
    }
    return false;
}

// What a BackendKeyData body ('K') holds: the backend process id and the secret that authorizes a cancel request.
struct BackendKey { pid: i64, key: i64 }

// Decodes a 'K' body. False when it is not eight bytes.
fn parse_backend_key(body: const u8[:]) -> BackendKey, bool {
    if body.len != 8 { return BackendKey { 0, 0 }, false; }
    return BackendKey { get_i32(body, 0), get_i32(body, 4) }, true;
}

// The transaction status byte of a ReadyForQuery body ('Z'): `I` idle, `T` in a transaction, `E` in a failed
// transaction. False for a body that is not one byte.
fn parse_ready(body: const u8[:]) -> u8, bool {
    if body.len != 1 { return 0, false; }
    if body[0] != 'I' && body[0] != 'T' && body[0] != 'E' { return 0, false; }
    return body[0], true;
}
