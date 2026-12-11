import base64;

// A scripted PostgreSQL backend that runs as a task on Aukio's simulation backend, so the whole client can be tested
// on every system without a database. It speaks enough of the protocol for the tests: trust, cleartext, md5 and
// SCRAM-SHA-256 login (the SCRAM proof is really verified), the simple and the extended query protocol for a few
// recognised statements, transactions, errors, notices, cancel requests and a few misbehaviours. Not a PostgreSQL.

// What the server does at login; a test sets it before the client connects.
let AUTH_TRUST:                 i64 = 0;
let AUTH_CLEAR:                 i64 = 1;
let AUTH_MD5_PW:                i64 = 2;
let AUTH_SCRAM_PW:              i64 = 3;
let AUTH_SCRAM_BAD_SIGNATURE:   i64 = 4;
let AUTH_UNSUPPORTED:           i64 = 5;
let AUTH_SCRAM_HUGE_ITERATIONS: i64 = 6;
let AUTH_SCRAM_WRONG_NONCE:     i64 = 7;
let AUTH_OVERSIZED_MESSAGE:     i64 = 8;
let AUTH_GARBAGE:               i64 = 9;
let AUTH_NO_SASL:               i64 = 10;

var fk_auth:     i64         = 0;
var fk_user:     const u8[:] = "alice";
var fk_password: const u8[:] = "secret";
// What the server saw and did, for the tests to check.
var fk_connections:       i64       = 0;
var fk_cancels:           i64       = 0;
var fk_queries:           i64       = 0;
var fk_last_sql:          u8[..256] = [];
var fk_terminated:        i64       = 0;
var fk_params_seen:       i64       = 0;
var fk_param0:            u8[..64]  = [];
var fk_param1:            u8[..64]  = [];
var fk_param2_null:       bool      = false;
var fk_login_ok:          bool      = false;
var fk_cancel_pid:        i64       = 0;
var fk_cancel_key:        i64       = 0;
var fk_password_messages: i64       = 0;

let FK_PID: i64 = 4242;
let FK_KEY: i64 = 987654321;

// One session's state: its receive buffer and send buffer and where the transaction stands. Four sessions can run at once.
struct Fk {
    rx:           u8[16384],
    start:        i64,
    end:          i64,
    tx:           u8[..131072],
    in_tx:        bool,
    failed_tx:    bool,
    ext_sql:      u8[..256],
    named_sql:    u8[2048],
    named_len:    i64[8],
    parsed:       bool,
    bare:         u8[..128],
    server_first: u8[..256],
    sleep:        u8[1],
}
var fk_s: Fk[4] = [Fk { .. }; 4];
// Parse and Close messages seen, for the prepared statement tests.
var fk_parses: i64 = 0;
var fk_closes: i64 = 0;

fn fk_be32(id: i64, at: i64) -> i64 { return pg::get_i32(fk_s[id].rx[..], at); }

// Appends one backend message to the send buffer.
fn fk_begin(id: i64, kind: u8) -> i64 { return pg::detail_begin(fk_s[id].tx, kind); }
fn fk_end_msg(id: i64, at: i64) { pg::detail_end(fk_s[id].tx, at, true); }

fn fk_auth_request(id: i64, code: i64) {
    let at = fk_begin(id, 'R');
    pg::detail_put_i32(fk_s[id].tx, code);
    fk_end_msg(id, at);
}

fn fk_ready(id: i64) {
    let at = fk_begin(id, 'Z');
    fk_s[id].tx.push(if fk_s[id].failed_tx { 'E' } else if fk_s[id].in_tx { 'T' } else { 'I' });
    fk_end_msg(id, at);
}

fn fk_error(id: i64, code: const u8[:], message: const u8[:]) {
    let at = fk_begin(id, 'E');
    fk_s[id].tx.push('S');
    pg::detail_put_cstr(fk_s[id].tx, "ERROR");
    fk_s[id].tx.push('C');
    pg::detail_put_cstr(fk_s[id].tx, code);
    fk_s[id].tx.push('M');
    pg::detail_put_cstr(fk_s[id].tx, message);
    fk_s[id].tx.push(0);
    fk_end_msg(id, at);
}

fn fk_notice(id: i64, message: const u8[:]) {
    let at = fk_begin(id, 'N');
    fk_s[id].tx.push('S');
    pg::detail_put_cstr(fk_s[id].tx, "NOTICE");
    fk_s[id].tx.push('M');
    pg::detail_put_cstr(fk_s[id].tx, message);
    fk_s[id].tx.push(0);
    fk_end_msg(id, at);
}

fn fk_complete(id: i64, tag: const u8[:]) {
    let at = fk_begin(id, 'C');
    pg::detail_put_cstr(fk_s[id].tx, tag);
    fk_end_msg(id, at);
}

fn fk_columns(id: i64, names: const u8[:], types: const u8[:]) {
    // names is a comma separated list; types holds one OID code per column: i (int8), t (text), b (bool).
    let parts = split(names, ',');
    let at = fk_begin(id, 'T');
    pg::detail_put_i16(fk_s[id].tx, parts.len);
    for i in parts.len {
        pg::detail_put_cstr(fk_s[id].tx, parts[i]);
        pg::detail_put_i32(fk_s[id].tx, 0);
        pg::detail_put_i16(fk_s[id].tx, 0);
        let oid = if types[i] == 'i' { 20 } else if types[i] == 'b' { 16 } else { 25 };
        pg::detail_put_i32(fk_s[id].tx, oid);
        pg::detail_put_i16(fk_s[id].tx, -1);
        pg::detail_put_i32(fk_s[id].tx, -1);
        pg::detail_put_i16(fk_s[id].tx, 0);
    }
    fk_end_msg(id, at);
}

// A row of text cells; an empty cell with the leading character `~` is NULL.
fn fk_row(id: i64, cells: const u8[:]) {
    let parts = split(cells, ',');
    let at = fk_begin(id, 'D');
    pg::detail_put_i16(fk_s[id].tx, parts.len);
    for i in parts.len {
        if parts[i] == "~" {
            pg::detail_put_i32(fk_s[id].tx, -1);
        } else {
            pg::detail_put_i32(fk_s[id].tx, parts[i].len);
            pg::detail_put_text(fk_s[id].tx, parts[i]);
        }
    }
    fk_end_msg(id, at);
}

fn fk_value(id: i64, text: const u8[:]) {
    let at = fk_begin(id, 'D');
    pg::detail_put_i16(fk_s[id].tx, 1);
    pg::detail_put_i32(fk_s[id].tx, text.len);
    pg::detail_put_text(fk_s[id].tx, text);
    fk_end_msg(id, at);
}

// Reads until at least `need` bytes sit in the buffer from `fk_s[id].start`. False when the client closed or failed.
coro fn fk_fill(id: i64, s: aukio::TcpStream, need: i64) -> bool yield aukio::Waits resume aukio::Event {
    while fk_s[id].end - fk_s[id].start < need {
        if fk_s[id].start > 0 {
            let n = fk_s[id].end - fk_s[id].start;
            for i in n { fk_s[id].rx[i] = fk_s[id].rx[fk_s[id].start + i]; }
            fk_s[id].start = 0;
            fk_s[id].end = n;
        }
        let r = aukio::read(s, fk_s[id].rx[fk_s[id].end..]);
        if r.err != aukio::Err.Ok || r.n == 0 { return false; }
        fk_s[id].end += r.n;
    }
    return true;
}

// Reads the next frontend message. `kind` is 0 for an untagged (startup) message. Returns false when the client went away.
// The body is fk_s[id].rx[fk_s[id].start + header..start + total].
struct FkMsg { ok: bool, kind: u8, header: i64, total: i64 }

coro fn fk_next(id: i64, s: aukio::TcpStream, tagged: bool) -> FkMsg yield aukio::Waits resume aukio::Event {
    let header = if tagged { 5 } else { 4 };
    if !fk_fill(id, s, header) { return FkMsg { false, 0, 0, 0 }; }
    let length = fk_be32(id, fk_s[id].start + header - 4);
    let total = if tagged { length + 1 } else { length };
    if length < 4 || total > 16000 { return FkMsg { false, 0, 0, 0 }; }
    if !fk_fill(id, s, total) { return FkMsg { false, 0, 0, 0 }; }
    return FkMsg { true, if tagged { fk_s[id].rx[fk_s[id].start] } else { 0 }, header, total };
}

fn fk_consume(id: i64, m: FkMsg) { fk_s[id].start += m.total; }

coro fn fk_send(id: i64, s: aukio::TcpStream) -> bool yield aukio::Waits resume aukio::Event {
    let w = aukio::write_all(s, fk_s[id].tx[..]);
    fk_s[id].tx.clear();
    return w.err == aukio::Err.Ok;
}

var fk_salt: u8[16] = [11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 121, 132, 143, 154, 165, 176];

// The server's side of SCRAM, in two plain steps so no growable local lives across a wait. The first reads the client's
// first message, remembers what the proof is checked against and queues the server-first message.
fn fk_scram_first(id: i64, first: const u8[:]) -> bool {
    if first.len < 8 || first[..3] != "n,," { return false; }
    let bare = first[3..];
    fk_s[id].bare.clear();
    for k in bare.len { fk_s[id].bare.push(bare[k]); }
    var combined: u8[>..] = [];
    for k in 5..bare.len { combined.push(bare[k]); }
    combined.append("srvnonce0123456789");
    var server_first: u8[>..] = [];
    if fk_auth == AUTH_SCRAM_WRONG_NONCE {
        server_first.append("r=completelyDifferentNonce99,s=");
    } else {
        server_first.append("r=");
        server_first.append(combined[..]);
        server_first.append(",s=");
    }
    base64::encode(server_first, fk_salt[..]);
    server_first.append(",i=");
    format(server_first, fk_iterations());
    fk_s[id].server_first.clear();
    for k in server_first.len { fk_s[id].server_first.push(server_first[k]); }
    let r2 = fk_begin(id, 'R');
    pg::detail_put_i32(fk_s[id].tx, 11);
    pg::detail_put_text(fk_s[id].tx, server_first[..]);
    fk_end_msg(id, r2);
    return true;
}

fn fk_iterations() -> i64 { return if fk_auth == AUTH_SCRAM_HUGE_ITERATIONS { 99999999 } else { 64 }; }

// The second checks the proof in the client's final message and queues the server-final message.
fn fk_scram_final(id: i64, final_message: const u8[:]) -> bool {
    var proof_at = -1;
    for k in final_message.len - 3 { if final_message[k] == ',' && final_message[k + 1] == 'p' && final_message[k + 2] == '=' { proof_at = k; } }
    if proof_at < 0 { return false; }
    var proof: u8[>..] = [];
    if !base64::decode(proof, final_message[proof_at + 3..]) || proof.len != 32 { return false; }
    var auth_message: u8[>..] = [];
    auth_message.append(fk_s[id].bare[..]);
    auth_message.push(',');
    auth_message.append(fk_s[id].server_first[..]);
    auth_message.push(',');
    auth_message.append(final_message[..proof_at]);
    let salted = pg::pbkdf2_sha256(fk_password, fk_salt[..], fk_iterations());
    let client_key = pg::hmac_sha256(salted[..], "Client Key");
    let stored = pg::sha256(client_key[..]);
    let signature = pg::hmac_sha256(stored[..], auth_message[..]);
    var good = true;
    for k in 32 { if (client_key[k] ^ signature[k]) != proof[k] { good = false; } }
    if !good { return false; }
    let server_key = pg::hmac_sha256(salted[..], "Server Key");
    var sig = pg::hmac_sha256(server_key[..], auth_message[..]);
    if fk_auth == AUTH_SCRAM_BAD_SIGNATURE { sig[0] = sig[0] ^ 1; }
    var final_text: u8[>..] = [];
    final_text.append("v=");
    base64::encode(final_text, sig[..]);
    let r3 = fk_begin(id, 'R');
    pg::detail_put_i32(fk_s[id].tx, 12);
    pg::detail_put_text(fk_s[id].tx, final_text[..]);
    fk_end_msg(id, r3);
    return true;
}

fn fk_scram_offer(id: i64) {
    let at = fk_begin(id, 'R');
    pg::detail_put_i32(fk_s[id].tx, 10);
    pg::detail_put_cstr(fk_s[id].tx, if fk_auth != AUTH_NO_SASL { "SCRAM-SHA-256" } else { "OTHER-MECH" });
    fk_s[id].tx.push(0);
    fk_end_msg(id, at);
}

fn fk_message_text(id: i64, m: FkMsg) -> const u8[:] {
    return fk_s[id].rx[fk_s[id].start + 5..fk_s[id].start + m.total];
}

// Where the client's mechanism name ends and its first message starts in an SASLInitialResponse.
fn fk_first_message(id: i64, m: FkMsg) -> const u8[:] {
    let body = fk_message_text(id, m);
    let name_end = pg::find_zero(body, 0);
    if name_end < 0 || name_end + 5 > body.len { return body[0..0]; }
    return body[name_end + 5..];
}

// The SCRAM exchange as the server. Returns true when the client proved the password.
coro fn fk_scram(id: i64, s: aukio::TcpStream) -> bool yield aukio::Waits resume aukio::Event {
    fk_scram_offer(id);
    if !fk_send(id, s) { return false; }
    if fk_auth == AUTH_NO_SASL { return false; }
    let m = fk_next(id, s, true);
    if !m.ok || m.kind != 'p' { return false; }
    let ok1 = fk_scram_first(id, fk_first_message(id, m));
    fk_consume(id, m);
    if !ok1 { return false; }
    if !fk_send(id, s) { return false; }
    let m2 = fk_next(id, s, true);
    if !m2.ok || m2.kind != 'p' { return false; }
    let ok2 = fk_scram_final(id, fk_message_text(id, m2));
    fk_consume(id, m2);
    return ok2;
}

fn fk_startup_ok(id: i64) {
    fk_auth_request(id, 0);
    let a = fk_begin(id, 'S');
    pg::detail_put_cstr(fk_s[id].tx, "server_version");
    pg::detail_put_cstr(fk_s[id].tx, "17.2 (fake)");
    fk_end_msg(id, a);
    let b = fk_begin(id, 'S');
    pg::detail_put_cstr(fk_s[id].tx, "client_encoding");
    pg::detail_put_cstr(fk_s[id].tx, "UTF8");
    fk_end_msg(id, b);
    let k = fk_begin(id, 'K');
    pg::detail_put_i32(fk_s[id].tx, FK_PID);
    pg::detail_put_i32(fk_s[id].tx, FK_KEY);
    fk_end_msg(id, k);
    fk_ready(id);
}

// Handles the login. Returns true when the client is in.
coro fn fk_login(id: i64, s: aukio::TcpStream, m: FkMsg) -> bool yield aukio::Waits resume aukio::Event {
    // The startup message: protocol, then name and value pairs.
    let body = fk_s[id].rx[fk_s[id].start + 4..fk_s[id].start + m.total];
    let version = pg::get_i32(body, 0);
    var user: u8[..64] = [];
    var at = 4;
    while at < body.len && body[at] != 0 {
        let name_end = pg::find_zero(body, at);
        let value_end = pg::find_zero(body, name_end + 1);
        if name_end < 0 || value_end < 0 { return false; }
        if body[at..name_end] == "user" { for k in name_end + 1..value_end { user.push(body[k]); } }
        at = value_end + 1;
    }
    fk_consume(id, m);
    if version != 196608 { return false; }
    if fk_auth == AUTH_TRUST {
        fk_startup_ok(id);
        if !fk_send(id, s) { return false; }
        return true;
    }
    if fk_auth == AUTH_OVERSIZED_MESSAGE {
        fk_s[id].tx.push('R');
        pg::detail_put_i32(fk_s[id].tx, 100000000);
        fk_send(id, s);
        return false;
    }
    if fk_auth == AUTH_GARBAGE {
        fk_s[id].tx.push('R');
        pg::detail_put_i32(fk_s[id].tx, 2);
        fk_send(id, s);
        return false;
    }
    if fk_auth == AUTH_UNSUPPORTED {
        fk_auth_request(id, 2);
        fk_send(id, s);
        return false;
    }
    if fk_auth == AUTH_CLEAR || fk_auth == AUTH_MD5_PW {
        let r = fk_begin(id, 'R');
        if fk_auth == AUTH_CLEAR {
            pg::detail_put_i32(fk_s[id].tx, 3);
        } else {
            pg::detail_put_i32(fk_s[id].tx, 5);
            for k in 4 { fk_s[id].tx.push((k * 3 + 1) as! u8); }
        }
        fk_end_msg(id, r);
        if !fk_send(id, s) { return false; }
        let p = fk_next(id, s, true);
        if !p.ok || p.kind != 'p' { return false; }
        let given = fk_s[id].rx[fk_s[id].start + 5..fk_s[id].start + p.total - 1];
        var ok = false;
        if fk_auth == AUTH_CLEAR {
            ok = given == fk_password;
        } else {
            let salt: u8[4] = [1, 4, 7, 10];
            let want = pg::md5_password(user[..], fk_password, salt[..]);
            ok = given == want[..];
        }
        fk_consume(id, p);
        if !ok {
            fk_error(id, "28P01", "password authentication failed");
            fk_send(id, s);
            return false;
        }
        fk_startup_ok(id);
        return fk_send(id, s);
    }
    // SCRAM
    let proved = fk_scram(id, s);
    if !proved {
        fk_error(id, "28P01", "password authentication failed");
        fk_send(id, s);
        return false;
    }
    fk_startup_ok(id);
    return fk_send(id, s);
}

// What the extended exchange collected until Sync.
var fk_ext_params: i64 = 0;

// Answers a statement with the canned results below. `extended` makes it an extended exchange (no ReadyForQuery here).
fn fk_run_sql(id: i64, sql: const u8[:], extended: bool) {
    fk_queries++;
    fk_last_sql.clear();
    for k in sql.len { if k < 256 { fk_last_sql.push(sql[k]); } }
    if fk_s[id].failed_tx && sql != "ROLLBACK" && sql != "COMMIT" {
        fk_error(id, "25P02", "current transaction is aborted, commands ignored until end of transaction block");
        return;
    }
    if sql == "SELECT 1" {
        fk_columns(id, "?column?", "i");
        fk_value(id, "1");
        fk_complete(id, "SELECT 1");
    } else if sql == "SELECT 1; SELECT 2" {
        fk_columns(id, "a", "i");
        fk_value(id, "1");
        fk_complete(id, "SELECT 1");
        fk_columns(id, "b", "i");
        fk_value(id, "2");
        fk_complete(id, "SELECT 1");
    } else if sql == "ECHO" {
        fk_columns(id, "n,t,z", "itt");
        let at = fk_begin(id, 'D');
        pg::detail_put_i16(fk_s[id].tx, 3);
        pg::detail_put_i32(fk_s[id].tx, fk_param0.len);
        pg::detail_put_text(fk_s[id].tx, fk_param0[..]);
        pg::detail_put_i32(fk_s[id].tx, fk_param1.len);
        pg::detail_put_text(fk_s[id].tx, fk_param1[..]);
        pg::detail_put_i32(fk_s[id].tx, -1);
        fk_end_msg(id, at);
        fk_complete(id, "SELECT 1");
    } else if sql == "ROWS" {
        fk_columns(id, "id,name,flag,note", "itbt");
        fk_row(id, "1,ada,t,hello");
        fk_row(id, "2,grace,f,~");
        fk_row(id, "3,linus,t,");
        fk_complete(id, "SELECT 3");
    } else if sql == "MANY" {
        fk_columns(id, "a,b,c", "itt");
        for i in 300 {
            let at = fk_begin(id, 'D');
            pg::detail_put_i16(fk_s[id].tx, 3);
            var n: u8[..20] = [];
            format(n, i);
            pg::detail_put_i32(fk_s[id].tx, n.len);
            pg::detail_put_text(fk_s[id].tx, n[..]);
            pg::detail_put_i32(fk_s[id].tx, 5);
            pg::detail_put_text(fk_s[id].tx, "hello");
            pg::detail_put_i32(fk_s[id].tx, -1);
            fk_end_msg(id, at);
        }
        fk_complete(id, "SELECT 300");
    } else if sql == "CELLS" {
        fk_columns(id, "a,b,c", "itt");
        for _ in 1500 {
            let at = fk_begin(id, 'D');
            pg::detail_put_i16(fk_s[id].tx, 3);
            pg::detail_put_i32(fk_s[id].tx, 1);
            fk_s[id].tx.push('1');
            pg::detail_put_i32(fk_s[id].tx, 1);
            fk_s[id].tx.push('x');
            pg::detail_put_i32(fk_s[id].tx, -1);
            fk_end_msg(id, at);
        }
        fk_complete(id, "SELECT 1500");
    } else if sql == "BIGROW" {
        fk_columns(id, "blob", "t");
        for _ in 3 {
            let at = fk_begin(id, 'D');
            pg::detail_put_i16(fk_s[id].tx, 1);
            pg::detail_put_i32(fk_s[id].tx, 30000);
            for _ in 30000 { fk_s[id].tx.push('x'); }
            fk_end_msg(id, at);
        }
        fk_complete(id, "SELECT 3");
    } else if sql == "WIDE" {
        let at = fk_begin(id, 'T');
        pg::detail_put_i16(fk_s[id].tx, 1700);
        for _ in 1700 {
            pg::detail_put_cstr(fk_s[id].tx, "c");
            pg::detail_put_i32(fk_s[id].tx, 0);
            pg::detail_put_i16(fk_s[id].tx, 0);
            pg::detail_put_i32(fk_s[id].tx, 25);
            pg::detail_put_i16(fk_s[id].tx, -1);
            pg::detail_put_i32(fk_s[id].tx, -1);
            pg::detail_put_i16(fk_s[id].tx, 0);
        }
        fk_end_msg(id, at);
        let d = fk_begin(id, 'D');
        pg::detail_put_i16(fk_s[id].tx, 1700);
        for _ in 1700 { pg::detail_put_i32(fk_s[id].tx, -1); }
        fk_end_msg(id, d);
        fk_complete(id, "SELECT 1");
    } else if sql == "BADROW" {
        fk_columns(id, "a,b", "it");
        fk_row(id, "1");
        fk_complete(id, "SELECT 1");
    } else if sql == "BADERR" {
        let at = fk_begin(id, 'E');
        fk_s[id].tx.push('S');
        pg::detail_put_text(fk_s[id].tx, "ERROR");
        fk_end_msg(id, at);
    } else if sql == "COPYIN" {
        let at = fk_begin(id, 'G');
        fk_s[id].tx.push(0);
        pg::detail_put_i16(fk_s[id].tx, 0);
        fk_end_msg(id, at);
    } else if sql == "BADTAG" {
        let at = fk_begin(id, 'C');
        pg::detail_put_text(fk_s[id].tx, "SELECT 1");
        fk_end_msg(id, at);
    } else if sql == "HUGE" {
        fk_columns(id, "a", "t");
        fk_s[id].tx.push('D');
        pg::detail_put_i32(fk_s[id].tx, 100000000);
    } else if sql == "EXTRAZ" {
        fk_complete(id, "SELECT 0");
        fk_ready(id);
    } else if sql == "BADREADY" {
        let at = fk_begin(id, 'Z');
        fk_s[id].tx.push('X');
        fk_end_msg(id, at);
        return;
    } else if sql == "INSERT" {
        fk_complete(id, "INSERT 0 1");
    } else if sql == "NOTICE" {
        fk_notice(id, "heads up");
        fk_notice(id, "second notice");
        fk_complete(id, "DO");
    } else if sql == "BEGIN" {
        fk_s[id].in_tx = true;
        fk_complete(id, "BEGIN");
    } else if sql == "COMMIT" {
        fk_complete(id, if fk_s[id].failed_tx { "ROLLBACK" } else { "COMMIT" });
        fk_s[id].in_tx = false;
        fk_s[id].failed_tx = false;
    } else if sql == "ROLLBACK" {
        fk_s[id].in_tx = false;
        fk_s[id].failed_tx = false;
        fk_complete(id, "ROLLBACK");
    } else if sql == "FAIL" {
        fk_error(id, "42601", "syntax error at or near \"FAIL\"");
        if fk_s[id].in_tx { fk_s[id].failed_tx = true; }
    } else if sql == "UNIQUE" {
        let at = fk_begin(id, 'E');
        fk_s[id].tx.push('S');
        pg::detail_put_cstr(fk_s[id].tx, "ERROR");
        fk_s[id].tx.push('C');
        pg::detail_put_cstr(fk_s[id].tx, "23505");
        fk_s[id].tx.push('M');
        pg::detail_put_cstr(fk_s[id].tx, "duplicate key value violates unique constraint \"players_name_key\"");
        fk_s[id].tx.push('D');
        pg::detail_put_cstr(fk_s[id].tx, "Key (name)=(ada) already exists.");
        fk_s[id].tx.push('n');
        pg::detail_put_cstr(fk_s[id].tx, "players_name_key");
        fk_s[id].tx.push(0);
        fk_end_msg(id, at);
        if fk_s[id].in_tx { fk_s[id].failed_tx = true; }
    } else if sql == "" {
        let at = fk_begin(id, 'I');
        fk_end_msg(id, at);
    } else {
        fk_error(id, "42P01", "relation does not exist");
    }
}

// One client connection. Serves queries until the client leaves.
coro fn fk_session(id: i64, s: aukio::TcpStream) yield aukio::Waits resume aukio::Event {
    var stream = s;
    fk_s[id].start = 0;
    fk_s[id].end = 0;
    fk_s[id].tx.clear();
    fk_s[id].in_tx = false;
    fk_s[id].failed_tx = false;
    let first = fk_next(id, stream, false);
    if !first.ok { aukio::close(stream); return; }
    // A cancel request is a startup-sized message with its own code.
    if first.total == 16 && fk_be32(id, fk_s[id].start + 4) == 80877102 {
        fk_cancels++;
        fk_cancel_pid = fk_be32(id, fk_s[id].start + 8);
        fk_cancel_key = fk_be32(id, fk_s[id].start + 12);
        aukio::close(stream);
        return;
    }
    fk_connections++;
    fk_login_ok = false;
    if !fk_login(id, stream, first) { aukio::close(stream); return; }
    fk_login_ok = true;
    var extended_sql: u8[..256] = [];
    loop {
        let m = fk_next(id, stream, true);
        if !m.ok { break; }
        let kind = m.kind;
        let body = fk_s[id].rx[fk_s[id].start + 5..fk_s[id].start + m.total];
        if kind == 'X' { fk_terminated++; fk_consume(id, m); break; }
        if kind == 'Q' {
            let sql = body[..body.len - 1];
            if sql == "SLEEP" {
                // Never answers: the query is stuck. Wait for the client to give up.
                fk_consume(id, m);
                let r = aukio::read(stream, fk_s[id].sleep[..]);
                break;
            }
            if sql == "HANGUP" { break; }
            fk_run_sql(id, sql, false);
            fk_consume(id, m);
            fk_ready(id);
            if !fk_send(id, stream) { break; }
        } else if kind == 'P' {
            // name, sql, parameter count
            let name_end = pg::find_zero(body, 0);
            let sql_end = pg::find_zero(body, name_end + 1);
            extended_sql.clear();
            for k in name_end + 1..sql_end { extended_sql.push(body[k]); }
            fk_s[id].ext_sql = extended_sql;
            fk_s[id].parsed = true;
            fk_parses++;
            if name_end == 2 && body[0] == 's' && body[1] >= '0' && body[1] <= '7' {
                let slot = (body[1] - '0') as i64;
                fk_s[id].named_len[slot] = extended_sql.len;
                for k in extended_sql.len { fk_s[id].named_sql[slot * 256 + k] = extended_sql[k]; }
            }
            fk_consume(id, m);
        } else if kind == 'B' {
            // portal, statement, format codes, parameters
            var at = pg::find_zero(body, 0) + 1;
            let stmt_end = pg::find_zero(body, at);
            if stmt_end == at + 2 && body[at] == 's' && body[at + 1] >= '0' && body[at + 1] <= '7' {
                let slot = (body[at + 1] - '0') as i64;
                extended_sql.clear();
                for k in fk_s[id].named_len[slot] { extended_sql.push(fk_s[id].named_sql[slot * 256 + k]); }
                fk_s[id].ext_sql = extended_sql;
            }
            at = stmt_end + 1;
            let formats = pg::get_i16(body, at);
            at += 2 + formats * 2;
            let count = pg::get_i16(body, at);
            at += 2;
            fk_params_seen = count;
            fk_param0.clear();
            fk_param1.clear();
            fk_param2_null = false;
            for i in count {
                let n = pg::get_i32(body, at);
                at += 4;
                if n >= 0 {
                    for k in n {
                        if i == 0 && fk_param0.len < 64 { fk_param0.push(body[at + k]); }
                        if i == 1 && fk_param1.len < 64 { fk_param1.push(body[at + k]); }
                    }
                    at += n;
                } else if i == 2 {
                    fk_param2_null = true;
                }
            }
            fk_consume(id, m);
        } else if kind == 'C' {
            fk_closes++;
            fk_consume(id, m);
        } else if kind == 'D' || kind == 'E' {
            fk_consume(id, m);
        } else if kind == 'S' {
            fk_consume(id, m);
            // Like the real server: a statement with a syntax error (the fake knows `SELEC`) fails its Parse, so no ParseComplete.
            if fk_s[id].parsed && !fk_s[id].failed_tx && fk_s[id].ext_sql[..] != "SELEC 1" {
                let pc = fk_begin(id, '1');
                fk_end_msg(id, pc);
            }
            fk_s[id].parsed = false;
            fk_run_sql(id, fk_s[id].ext_sql[..], true);
            fk_ready(id);
            if !fk_send(id, stream) { break; }
        } else {
            if kind == 'p' { fk_password_messages++; }
            fk_consume(id, m);
        }
    }
    aukio::close(stream);
}

// Accepts connections and serves each in its own task, until `count` were accepted. The sessions share the server's
// buffers, so the tests never run two of them at the same time except for a cancel request, which only reads its first
// message while the other session waits in `SLEEP`. `tasks` is the test's task table, which must hold `fk_session` tasks.
coro fn fk_server<TT>(tasks: TT&, l: aukio::TcpListener, count: i64) -> i64 yield aukio::Waits resume aukio::Event {
    var n = 0;
    while n < count {
        let a = aukio::accept(l);
        if a.err == aukio::Err.Again { continue; }
        guard a.err == aukio::Err.Ok else { return -1; }
        aukio::spawn_detached(tasks, fk_session { n % 4, a.stream });
        n++;
    }
    return n;
}
