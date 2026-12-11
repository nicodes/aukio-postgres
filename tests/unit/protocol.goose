// The protocol layer without sockets: message encodings against bytes worked out by hand from the protocol
// documentation, framing, decoders, typed parameters and results, and the SCRAM exchange of RFC 7677.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "../..";
import platform.aukio;
import support from "../support";

fn from_hex(text: const u8[:], out: u8[>..]&) {
    var i = 0;
    while i < text.len {
        let a = if text[i] <= '9' { text[i] - '0' } else { text[i] - 'a' + 10 };
        let b = if text[i + 1] <= '9' { text[i + 1] - '0' } else { text[i + 1] - 'a' + 10 };
        out.push((a << 4) | b);
        i += 2;
    }
}

fn encodings() {
    var out: u8[>..] = [];
    pg::startup_message(out, "alice", "shop", "t");
    check_hex("startup", out[..], "0000004a000300007573657200616c6963650064617461626173650073686f7000636c69656e745f656e636f64696e670055544638006170706c69636174696f6e5f6e616d6500740000");
    check_int("startup size", pg::startup_size("alice", "shop", "t"), out.len);
    out.clear();
    pg::startup_message(out, "bob", "", "");
    check_int("startup size without optional names", pg::startup_size("bob", "", ""), out.len);
    out.clear();
    pg::query_message(out, "SELECT 1");
    check_hex("query", out[..], "510000000d53454c454354203100");
    out.clear();
    pg::password_message(out, "secret");
    check_hex("password", out[..], "700000000b73656372657400");
    out.clear();
    pg::sync_message(out);
    pg::terminate_message(out);
    check_hex("sync and terminate", out[..], "53000000045800000004");
    out.clear();
    pg::cancel_request(out, 1234, -5);
    check_hex("cancel request", out[..], "0000001004d2162e000004d2fffffffb");
    out.clear();
    pg::sasl_initial_response(out, "SCRAM-SHA-256", "n,,n=,r=abc");
    check_hex("sasl initial", out[..], "7000000021534352414d2d5348412d323536000000000b6e2c2c6e3d2c723d616263");
    out.clear();
    pg::describe_portal_message(out);
    pg::execute_message(out);
    check_hex("describe and execute", out[..], "4400000006500045000000090000000000");
    out.clear();
    pg::execute_rows_message(out, 1000);
    pg::flush_message(out);
    check_hex("execute with a row limit, flush", out[..], "450000000900000003e84800000004");
}

fn extended() {
    var p = pg::Params { .. };
    pg::params_clear(p);
    check("add i64", pg::add_i64(p, 42));
    check("add text", pg::add_text(p, "x"));
    check("add null", pg::add_null(p));
    check("add bool", pg::add_bool(p, true));
    var out: u8[>..] = [];
    let sql = "SELECT $1,$2,$3,$4";
    pg::parse_message(out, sql, p);
    check_hex("parse", out[..], "500000002a0053454c4543542024312c24322c24332c243400000400000014000000190000000000000010");
    out.clear();
    pg::bind_message(out, p);
    check_hex("bind", out[..], "420000002400000001000000040000000234320000000178ffffffff000000017400010000");
    out.clear();
    pg::parse_message(out, sql, p);
    pg::bind_message(out, p);
    pg::describe_portal_message(out);
    pg::execute_message(out);
    pg::sync_message(out);
    check_int("extended size", pg::extended_size(sql, p), out.len);

    pg::params_clear(p);
    pg::add_i64(p, -9223372036854775807 - 1);
    pg::add_i64(p, 0);
    pg::add_i64(p, 9223372036854775807);
    pg::add_i32(p, -2147483647 - 1);
    pg::add_bytes(p, "\x00\xff\x10");
    pg::add_f64(p, 0.5);
    pg::add_f64(p, 1.0 / 0.0);
    out.clear();
    pg::bind_message(out, p);
    check_hex("bind values", out[..], "42000000720000000100000007000000142d39323233333732303336383534373735383038000000013000000013393232333337323033363835343737353830370000000b2d32313437343833363438000000085c7830306666313000000003302e3500000008496e66696e69747900010000");
    pg::params_clear(p);
    var filled = 0;
    for i in pg::MAX_PARAMS + 10 { if pg::add_i64(p, i) { filled++; } }
    check_int("parameter limit", filled, pg::MAX_PARAMS);
    check_int("parameter count after limit", p.count, pg::MAX_PARAMS);
    pg::params_clear(p);
    var big: u8[>..] = [];
    for _ in pg::PARAM_BYTES / 2 { big.push(65); }
    check("fits once", pg::add_text(p, big[..]));
    check("fits twice", pg::add_text(p, big[..]));
    check("refuses over the byte limit", !pg::add_text(p, big[..1]));
    check_int("count after refusal", p.count, 2);
}

fn framing() {
    var bytes: u8[>..] = [];
    from_hex("5a0000000554", bytes);
    let f = pg::frame(bytes[..], 100);
    check("ready is complete", f.status == pg::FrameStatus.Complete && f.kind == 'Z' && f.size == 6);
    var split = pg::frame(bytes[..5], 100);
    check("five bytes of six are incomplete", split.status == pg::FrameStatus.Incomplete && split.size == 6);
    split = pg::frame(bytes[..3], 100);
    check("three bytes are incomplete", split.status == pg::FrameStatus.Incomplete);
    check("small limit", pg::frame(bytes[..], 5).status == pg::FrameStatus.TooLarge);
    var bad: u8[>..] = [];
    from_hex("5a00000003", bad);
    check("short length is invalid", pg::frame(bad[..], 100).status == pg::FrameStatus.Invalid);
    var neg: u8[>..] = [];
    from_hex("5aff000000", neg);
    check("negative length is invalid", pg::frame(neg[..], 100).status == pg::FrameStatus.Invalid);
    var huge: u8[>..] = [];
    from_hex("5a7fffffff", huge);
    check("huge length is too large", pg::frame(huge[..], 1000000).status == pg::FrameStatus.TooLarge);
}

fn unhex(text: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    from_hex(text, out);
    return out;
}

fn results() {
    var r = pg::Results { .. };
    pg::results_clear(r);
    let desc_m = unhex("54000000320002696400000040000001000000140008ffffffff00006e616d650000004000000200000019ffffffffffff0000");
    let desc = desc_m[5..];
    check("columns decode", pg::results_columns(r, desc) == pg::Decode.Ok);
    check_int("column count", r.columns, 2);
    check_text("column 0", pg::column_name(r, 0), "id");
    check_text("column 1", pg::column_name(r, 1), "name");
    check_int("column index", pg::column_index(r, "name"), 1);
    check_int("missing column", pg::column_index(r, "nope"), -1);
    check_int("type oid", pg::column_type_oid(r, 1), pg::OID_TEXT);
    let row1_m = unhex("44000000120002000000013100000003616461");
    let row1 = row1_m[5..];
    check("row 1", pg::results_row(r, row1) == pg::Decode.Ok);
    let row2_m = unhex("44000000100002000000023232ffffffff");
    let row2 = row2_m[5..];
    check("row 2", pg::results_row(r, row2) == pg::Decode.Ok);
    check_int("rows", r.rows, 2);
    let n, ok = pg::cell_i64(r, 1, 0);
    check("cell_i64", ok && n == 22);
    check_text("text", pg::cell_text(r, 0, 1), "ada");
    check("null", pg::is_null(r, 1, 1));
    let m, ok2 = pg::cell_i64(r, 1, 1);
    check("null is not an integer", !ok2);
    let bad_m = unhex("44000000100002000000023232ffffff");
    let bad = bad_m[5..];
    check("truncated row is malformed", pg::results_row(r, bad) == pg::Decode.Malformed);
    let wrong_m = unhex("440000000a00010000000131");
    let wrong = wrong_m[5..];
    check("wrong column count is malformed", pg::results_row(r, wrong) == pg::Decode.Malformed);
    check_int("rows unchanged by bad rows", r.rows, 2);
    // A description that lies about its size.
    check("short description is malformed", pg::results_columns(r, desc[..10]) == pg::Decode.Malformed);

    // Fill the result store: a row of 64 five-byte cells takes 322 bytes, so with room for 64 rows the 65th is truncated.
    r.limit = 322 * 64;
    var wide: u8[>..] = [];
    wide.push(0);
    wide.push(64);
    for i in 64 {
        wide.push('c');
        wide.push(0);
        for _ in 18 { wide.push(0); }
    }
    check("wide description", pg::results_columns(r, wide[..]) == pg::Decode.Ok);
    var line: u8[>..] = [];
    line.push(0);
    line.push(64);
    for i in 64 { for _ in 3 { line.push(0); } line.push(1); line.push('x'); }
    var stored = 0;
    var full = false;
    for i in 70 {
        let d = pg::results_row(r, line[..]);
        if d == pg::Decode.Ok { stored++; }
        if d == pg::Decode.Full { full = true; }
    }
    check_int("rows stored before full", stored, 64);
    check("full is reported", full && r.truncated);

    check_int("parse_i64 max", pg::parse_i64("9223372036854775807"), 9223372036854775807);
    let min, minok = pg::parse_i64("-9223372036854775808");
    check("parse_i64 min", minok && min == -9223372036854775807 - 1);
    let over, overok = pg::parse_i64("9223372036854775808");
    check("parse_i64 overflow", !overok);
    let junk, junkok = pg::parse_i64("12a");
    check("parse_i64 junk", !junkok);
    let f, fok = pg::parse_f64("0.1");
    check("parse_f64", fok && f == 0.1);
    let big, bigok = pg::parse_f64("1.5e300");
    check("parse_f64 exponent", bigok && big == 1.5e300);
    let inf, infok = pg::parse_f64("-Infinity");
    check("parse_f64 infinity", infok && inf < -1.0e308);
    let flag, flagok = pg::parse_bool("t");
    check("parse_bool", flagok && flag);
    var raw: u8[>..] = [];
    check("hex bytes", pg::decode_hex_bytes("\\x00ff10", raw));
    check_hex("hex bytes value", raw[..], "00ff10");
    var raw2: u8[>..] = [];
    check("hex bytes rejects text", !pg::decode_hex_bytes("\\xzz", raw2) && !pg::decode_hex_bytes("00", raw2) && !pg::decode_hex_bytes("\\x0", raw2));
    check_int("tag rows insert", pg::tag_rows("INSERT 0 3"), 3);
    check_int("tag rows update", pg::tag_rows("UPDATE 12"), 12);
    check_int("tag without rows", pg::tag_rows("BEGIN"), -1);
}

fn errors() {
    var bytes: u8[>..] = [];
    let body_m = unhex("4500000035534552524f5200564552524f5200433233353035004d6475706c6963617465206b657900447468652064657461696c0000");
    let body = body_m[5..];
    check("error body valid", pg::error_body_valid(body));
    let code, ok = pg::error_field(body, pg::FIELD_SQLSTATE);
    check_text("sqlstate", code, "23505");
    let message, ok2 = pg::error_field(body, pg::FIELD_MESSAGE);
    check_text("message", message, "duplicate key");
    let hint, ok3 = pg::error_field(body, pg::FIELD_HINT);
    check("absent hint", !ok3);
    check("cut error body is invalid", !pg::error_body_valid(body[..body.len - 1]));

    let md5_m = unhex("520000000c0000000501020304");
    let md5 = md5_m[5..];
    let a, aok = pg::parse_auth(md5);
    check("md5 request", aok && a.code == pg::AUTH_MD5 && a.salt[0] == 1 && a.salt[3] == 4);
    let sasl_m = unhex("52000000170000000a534352414d2d5348412d3235360000");
    let sasl = sasl_m[5..];
    let s, sok = pg::parse_auth(sasl);
    check("sasl request", sok && s.code == pg::AUTH_SASL);
    check("sasl offers scram", pg::sasl_offers(sasl[4..], "SCRAM-SHA-256"));
    check("sasl does not offer other", !pg::sasl_offers(sasl[4..], "SCRAM-SHA-256-PLUS"));
    let short_m = unhex("520000000b000000050102");
    let short = short_m[5..];
    let sh, shok = pg::parse_auth(short);
    check("short md5 request is malformed", !shok);
    let key_m = unhex("4b0000000c000004d2fffffffb");
    let key = key_m[5..];
    let k, kok = pg::parse_backend_key(key);
    check("backend key", kok && k.pid == 1234 && k.key == -5);
    let ready_m = unhex("5a0000000554");
    let ready = ready_m[5..];
    let st, stok = pg::parse_ready(ready);
    check("ready status", stok && st == 'T');
}

fn scram() {
    // RFC 7677 section 3, with the client's user name `user` in the first message.
    var s = pg::Scram { .. };
    s.nonce.clear();
    s.nonce.append("rOprNGfwEbeRWgbNEkqO");
    s.first_bare.clear();
    s.first_bare.append("n=user,r=rOprNGfwEbeRWgbNEkqO");
    var out: u8[>..] = [];
    let first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    check("scram continue", pg::scram_continue(s, "pencil", first, out));
    check_text("scram client final", out[..], "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
    check("scram server signature", pg::scram_finish(s, "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
    check("scram rejects a wrong signature", !pg::scram_finish(s, "v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
    check("scram rejects an error", !pg::scram_finish(s, "e=invalid-proof"));

    // Refusals.
    out.clear();
    // The same login again is answered from the cache, with the same result; another password is not.
    var seed: u8[32] = [9; 32];
    pg::scram_cache_seed(seed[..]);
    let hits0 = pg::scram_cache_hit_count();
    var out2: u8[>..] = [];
    check("scram continue, cache cold", pg::scram_continue(s, "pencil", first, out2));
    var out3: u8[>..] = [];
    check("scram continue, cache warm", pg::scram_continue(s, "pencil", first, out3));
    check_int("warm login hit the cache once", pg::scram_cache_hit_count() - hits0, 1);
    check_text("cached result is the same", out3[..], out2[..]);
    var out4: u8[>..] = [];
    check("scram continue, other password", pg::scram_continue(s, "pencil2", first, out4));
    check_int("other password missed", pg::scram_cache_hit_count() - hits0, 1);
    pg::scram_cache_set(false);
    var out5: u8[>..] = [];
    check("scram continue, cache off", pg::scram_continue(s, "pencil", first, out5));
    check_text("same without the cache", out5[..], out2[..]);
    check_int("off does not hit", pg::scram_cache_hit_count() - hits0, 1);
    pg::scram_cache_set(true);
    check("nonce must extend ours", !pg::scram_continue(s, "pencil", "r=otherNONCEotherNONCE,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", out));
    check("nonce must be longer than ours", !pg::scram_continue(s, "pencil", "r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", out));
    check("iterations are capped", !pg::scram_continue(s, "pencil", "r=rOprNGfwEbeRWgbNEkqOxx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=100000000", out));
    check("zero iterations are refused", !pg::scram_continue(s, "pencil", "r=rOprNGfwEbeRWgbNEkqOxx,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0", out));
    check("bad salt is refused", !pg::scram_continue(s, "pencil", "r=rOprNGfwEbeRWgbNEkqOxx,s=!!!,i=4096", out));
    check("missing field is refused", !pg::scram_continue(s, "pencil", "r=rOprNGfwEbeRWgbNEkqOxx,s=W22ZaJ0SNY7soEsUEjb6gQ==", out));

    // The first message uses the random bytes given.
    var t = pg::Scram { .. };
    var random: u8[18] = [0; 18];
    for i in 18 { random[i] = (i * 7 + 1) as! u8; }
    var first_message: u8[>..] = [];
    pg::scram_start(t, random[..], first_message);
    var expect: u8[>..] = [];
    expect.append("n,,n=,r=");
    base64::encode(expect, random[..]);
    check_text("scram first message", first_message[..], expect[..]);
}

fn main() {
    encodings();
    extended();
    framing();
    results();
    errors();
    scram();
    finish();
}
