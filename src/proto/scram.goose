namespace pg;
import base64;

// The client side of SCRAM-SHA-256 (RFC 5802, RFC 7677) as PostgreSQL speaks it: no channel binding, the user name left
// empty in the SCRAM messages because the server takes it from the startup message, and the password used as given (the
// server falls back to the raw bytes when SASLprep would reject it, so non-ASCII passwords that need normalization are
// not supported in v0.1).

// The mechanism name to send in SASLInitialResponse.
let SCRAM_MECHANISM: const u8[:] = "SCRAM-SHA-256";
// The most iterations a server may ask for; more is refused, so a hostile server cannot stall the client.
let SCRAM_MAX_ITERATIONS: i64 = 1000000;
// How many random bytes a nonce is made of.
let SCRAM_NONCE_BYTES: i64 = 18;

// What the client remembers between the first message and the server's final message.
struct Scram {
    nonce:            u8[..32],
    first_bare:       u8[..48],
    server_signature: u8[32],
}

// Starts an exchange with `random` (`SCRAM_NONCE_BYTES` fresh random bytes) and appends the client-first message to `out`.
fn scram_start(s: Scram&, random: const u8[:], out: u8[>..]&) {
    s.nonce.clear();
    s.first_bare.clear();
    var text: u8[>..] = [];
    base64::encode(text, random);
    for b in text[..] { s.nonce.push(b); }
    s.first_bare.append("n=,r=");
    for b in s.nonce[..] { s.first_bare.push(b); }
    out.append("n,,");
    out.append(s.first_bare[..]);
}

// Reads a decimal integer at the start of `s`; returns it and the position after it, or -1 when there are no digits.
fn detail_leading_int(s: const u8[:]) -> i64, i64 {
    var i = 0;
    var v = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        v = v * 10 + (s[i] - '0');
        if v > 1000000000000 { return -1, -1; }
        i++;
    }
    if i == 0 { return -1, -1; }
    return v, i;
}

// Answers the server-first message: checks it, derives the keys from `password` and appends the client-final message to
// `out`. False when the server's message is malformed, does not extend our nonce, asks for too few or too many
// iterations, or the salt is not Base64; `out` is then unspecified.
fn scram_continue(s: Scram&, password: const u8[:], server_first: const u8[:], out: u8[>..]&) -> bool {
    // r=<nonce>,s=<salt>,i=<iterations>
    if server_first.len < 2 || server_first[0] != 'r' || server_first[1] != '=' { return false; }
    let nonce_end = find_byte(server_first, ',', 2);
    if nonce_end < 0 { return false; }
    let combined = server_first[2..nonce_end];
    if combined.len <= s.nonce.len { return false; }
    if combined[..s.nonce.len] != s.nonce[..] { return false; }
    let rest = server_first[nonce_end + 1..];
    if rest.len < 2 || rest[0] != 's' || rest[1] != '=' { return false; }
    let salt_end = find_byte(rest, ',', 2);
    if salt_end < 0 { return false; }
    var salt: u8[>..] = [];
    if !base64::decode(salt, rest[2..salt_end]) { return false; }
    let after = rest[salt_end + 1..];
    if after.len < 2 || after[0] != 'i' || after[1] != '=' { return false; }
    let iterations, used = detail_leading_int(after[2..]);
    if iterations < 1 || iterations > SCRAM_MAX_ITERATIONS { return false; }
    if 2 + used < after.len && after[2 + used] != ',' { return false; }

    var without_proof: u8[>..] = [];
    without_proof.append("c=biws,r=");
    without_proof.append(combined);

    var auth: u8[>..] = [];
    auth.append(s.first_bare[..]);
    auth.push(',');
    auth.append(server_first);
    auth.push(',');
    auth.append(without_proof[..]);

    let salted = pbkdf2_sha256(password, salt[..], iterations);
    let client_key = hmac_sha256(salted[..], "Client Key");
    let stored_key = sha256(client_key[..]);
    let signature = hmac_sha256(stored_key[..], auth[..]);
    var proof: u8[32] = [0; 32];
    for i in 32 { proof[i] = client_key[i] ^ signature[i]; }
    let server_key = hmac_sha256(salted[..], "Server Key");
    s.server_signature = hmac_sha256(server_key[..], auth[..]);

    out.append(without_proof[..]);
    out.append(",p=");
    base64::encode(out, proof[..]);
    return true;
}

// Checks the server-final message (`v=<signature>`) against the signature worked out in `scram_continue`: it proves the
// server knew the password's verifier. False on anything else, which includes an `e=` error from the server.
fn scram_finish(s: Scram&, server_final: const u8[:]) -> bool {
    if server_final.len < 2 || server_final[0] != 'v' || server_final[1] != '=' { return false; }
    var sig: u8[>..] = [];
    if !base64::decode(sig, server_final[2..]) { return false; }
    if sig.len != 32 { return false; }
    var diff: u8 = 0;
    for i in 32 { diff |= sig[i] ^ s.server_signature[i]; }
    return diff == 0;
}

// The position of `b` in `d` at or after `at`, or -1.
fn find_byte(d: const u8[:], b: u8, at: i64) -> i64 {
    var i = at;
    while i < d.len {
        if d[i] == b { return i; }
        i++;
    }
    return -1;
}
