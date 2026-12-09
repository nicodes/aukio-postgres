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

// ---- The salted-password cache ----
//
// Deriving the salted password (PBKDF2 with the server's salt and iteration count, 4096 rounds by default) is 1.7 ms of
// the 5 ms a login takes here, and a pool that reconnects, or a program that opens several connections as the same role,
// repeats it for a result that does not change. The result is therefore remembered, for up to `SCRAM_CACHE_ENTRIES`
// (password, salt, iterations) triples, and the next login with the same three skips the derivation.
//
// What is kept is the 32-byte salted password, which is what the client proof is made from: whoever reads it from the
// process can log in to a server with that salt and iteration count, and nothing else (it is not the password, and PBKDF2
// cannot be run backwards, but it is as good as the password for that server). That is the sensitivity of the password
// itself, which each connection slot already holds in memory until the slot is freed; the cache adds the same secret for
// the life of the process. An entry is found by a key, the HMAC-SHA-256 of the password, salt and iteration count under a
// random key made once per process, so a dump of the cache alone does not show which password an entry belongs to. A wrong
// entry cannot cause a login the server would not accept: the client proof and the server's signature are checked as
// before, and a password or salt that changed has a different key. `scram_cache_set(false)` turns the cache off and
// forgets it; `scram_cache_clear` forgets it without turning it off.

// How many salted passwords the cache keeps; the oldest makes room for a new one.
let SCRAM_CACHE_ENTRIES: i64 = 16;

// One cache entry: the key and the salted password it stands for.
struct SaltedPassword { key: u8[32], salted: u8[32] }

// The cached salted passwords.
var scram_cache:         SaltedPassword[..16] = [];
// Where the next entry goes (the oldest is overwritten).
var scram_cache_next:    i64                  = 0;
// The per-process key that entries are found by.
var scram_cache_secret:  u8[32]               = [0; 32];
// Whether the key was made yet.
var scram_cache_seeded:  bool                 = false;
// Whether the cache is on.
var scram_cache_enabled: bool                 = true;
// Logins that used a cached entry.
var scram_cache_hits:    i64                  = 0;

// Gives the cache the 32 random bytes that key its entries; without them (or when it is off) every login derives. The
// connection layer calls this before its first login.
fn scram_cache_seed(random: const u8[:]) {
    if scram_cache_seeded || random.len < 32 { return; }
    for i in 32 { scram_cache_secret[i] = random[i]; }
    scram_cache_seeded = true;
}

// Turns the cache on (the default) or off. Turning it off forgets every entry.
fn scram_cache_set(on: bool) {
    scram_cache_enabled = on;
    if !on { scram_cache_clear(); }
}

// Forgets every entry and the key; the next login derives again and starts a new cache.
fn scram_cache_clear() {
    for e in 0..scram_cache.len {
        for i in 32 {
            scram_cache[e].key[i] = 0;
            scram_cache[e].salted[i] = 0;
        }
    }
    scram_cache.clear();
    scram_cache_next = 0;
    for i in 32 { scram_cache_secret[i] = 0; }
    scram_cache_seeded = false;
}

// How many logins the cache has answered without deriving.
fn scram_cache_hit_count() -> i64 {
    return scram_cache_hits;
}

// The salted password for these three: from the cache when it has them, else derived (and remembered).
fn scram_salted_password(password: const u8[:], salt: const u8[:], iterations: i64) -> u8[32] {
    if !scram_cache_enabled || !scram_cache_seeded { return pbkdf2_sha256(password, salt, iterations); }
    var message: u8[>..] = [];
    message.append(password);
    message.push(0);
    message.append(salt);
    message.push(0);
    for i in 8 { message.push((iterations >> (56 - 8 * i)) as! u8); }
    let key = hmac_sha256(scram_cache_secret[..], message[..]);
    for e in 0..scram_cache.len {
        var same: u8 = 0;
        for i in 32 { same |= scram_cache[e].key[i] ^ key[i]; }
        if same == 0 {
            scram_cache_hits++;
            return scram_cache[e].salted;
        }
    }
    let salted = pbkdf2_sha256(password, salt, iterations);
    let entry = SaltedPassword { key, salted };
    if scram_cache.len < SCRAM_CACHE_ENTRIES {
        scram_cache.push(entry);
    } else {
        scram_cache[scram_cache_next] = entry;
        scram_cache_next = (scram_cache_next + 1) % SCRAM_CACHE_ENTRIES;
    }
    return salted;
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

    let salted = scram_salted_password(password, salt[..], iterations);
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
