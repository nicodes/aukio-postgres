namespace pg;

// SHA-256 (FIPS 180-4), HMAC-SHA-256 (RFC 2104, RFC 4231) and PBKDF2-HMAC-SHA-256 (RFC 8018), written from the
// specifications for SCRAM-SHA-256 login. Written for correctness, not constant time: the only secrets they see are
// the user's own password on the user's own connection. Input is any byte slice; nothing allocates.

// The SHA-256 round constants (FIPS 180-4).
let SHA256_K: u32[64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// A running SHA-256 computation. Make one with `sha256_new`, feed it with `sha256_update`, finish with `sha256_final`.
// It is a plain value: copying it saves the state, which HMAC and PBKDF2 use.
struct Sha256 { h: u32[8], buf: u8[64], used: i64, total: u64 }

// Starts a SHA-256 computation.
fn sha256_new() -> Sha256 {
    return Sha256 {
        h:   [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
        buf: [0; 64], used: 0, total: 0,
    };
}

inline fn detail_rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32 - n)); }

fn detail_be32(d: const u8[:], j: i64) -> u32 {
    let a: u32 = d[j];
    let b: u32 = d[j + 1];
    let c: u32 = d[j + 2];
    let e: u32 = d[j + 3];
    return (a << 24) | (b << 16) | (c << 8) | e;
}

fn detail_sha256_compress(s: Sha256&, data: const u8[:], at: i64) {
    var m: u32[16] = [0; 16];
    for i in 16 { m[i] = detail_be32(data, at + i * 4); }
    detail_sha256_words(s.h, m);
}

// Adds `data` to the message being hashed.
fn sha256_update(s: Sha256&, data: const u8[:]) {
    s.total += data.len as u64;
    var i = 0;
    if s.used > 0 {
        while i < data.len && s.used < 64 {
            s.buf[s.used] = data[i];
            s.used++;
            i++;
        }
        if s.used == 64 {
            detail_sha256_compress(s, s.buf[..], 0);
            s.used = 0;
        }
    }
    while data.len - i >= 64 {
        detail_sha256_compress(s, data, i);
        i += 64;
    }
    while i < data.len {
        s.buf[s.used] = data[i];
        s.used++;
        i++;
    }
}

// Finishes the computation and returns the 32-byte digest. The state is spent afterwards.
fn sha256_final(s: Sha256&) -> u8[32] {
    let bits: u64 = s.total * 8;
    s.buf[s.used] = 0x80;
    s.used++;
    if s.used > 56 {
        while s.used < 64 { s.buf[s.used] = 0; s.used++; }
        detail_sha256_compress(s, s.buf[..], 0);
        s.used = 0;
    }
    while s.used < 56 { s.buf[s.used] = 0; s.used++; }
    for i in 8 { s.buf[56 + i] = (bits >> ((7 - i) * 8)) as! u8; }
    detail_sha256_compress(s, s.buf[..], 0);
    s.used = 0;
    var out: u8[32] = [0; 32];
    for i in 8 {
        let v = s.h[i];
        out[i * 4] = (v >> 24) as! u8;
        out[i * 4 + 1] = (v >> 16) as! u8;
        out[i * 4 + 2] = (v >> 8) as! u8;
        out[i * 4 + 3] = v as! u8;
    }
    return out;
}

// The SHA-256 digest of `data`.
fn sha256(data: const u8[:]) -> u8[32] {
    var s = sha256_new();
    sha256_update(s, data);
    return sha256_final(s);
}

// HMAC-SHA-256 with the key's two padded blocks already absorbed, so many messages under one key (PBKDF2) cost two
// compressions each instead of four. Make one with `hmac_sha256_new`.
struct HmacSha256 { inner: Sha256, outer: Sha256 }

// Prepares HMAC-SHA-256 under `key`, which may be any length.
fn hmac_sha256_new(key: const u8[:]) -> HmacSha256 {
    var k: u8[64] = [0; 64];
    if key.len > 64 {
        let d = sha256(key);
        for i in 32 { k[i] = d[i]; }
    } else {
        for i in key.len { k[i] = key[i]; }
    }
    var ipad: u8[64] = [0; 64];
    var opad: u8[64] = [0; 64];
    for i in 64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    var h = HmacSha256 { inner: sha256_new(), outer: sha256_new() };
    sha256_update(h.inner, ipad[..]);
    sha256_update(h.outer, opad[..]);
    return h;
}

// The HMAC of `a` followed by `b`, using a prepared key. Pass an empty `b` for a single part.
fn hmac_sha256_with(h: HmacSha256, a: const u8[:], b: const u8[:]) -> u8[32] {
    var inner = h.inner;
    sha256_update(inner, a);
    sha256_update(inner, b);
    let d = sha256_final(inner);
    var outer = h.outer;
    sha256_update(outer, d[..]);
    return sha256_final(outer);
}

// HMAC-SHA-256 of `message` under `key`.
fn hmac_sha256(key: const u8[:], message: const u8[:]) -> u8[32] {
    return hmac_sha256_with(hmac_sha256_new(key), message, "");
}

// One SHA-256 round: `kw` is the round constant plus the schedule word. `d` and `h` are the two variables it updates.
inline fn detail_sha256_round(a: u32, b: u32, c: u32, d: u32&, e: u32, f: u32, g: u32, h: u32&, kw: u32) {
    let t1 = h + (detail_rotr(e, 6) ^ detail_rotr(e, 11) ^ detail_rotr(e, 25)) + ((e & f) ^ (~e & g)) + kw;
    d += t1;
    h = t1 + (detail_rotr(a, 2) ^ detail_rotr(a, 13) ^ detail_rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
}

// One compression of the sixteen big-endian words `m` into the state `h`, with the message schedule built in place.
fn detail_sha256_words(h: u32[8]&, m: const u32[16]&) {
    var w: u32[64] = [0; 64];
    for i in 16 { w[i] = m[i]; }
    for i in 16..64 {
        let x = w[i - 15];
        let y = w[i - 2];
        let s0 = detail_rotr(x, 7) ^ detail_rotr(x, 18) ^ (x >> 3);
        let s1 = detail_rotr(y, 17) ^ detail_rotr(y, 19) ^ (y >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    var a = h[0];
    var b = h[1];
    var c = h[2];
    var d = h[3];
    var e = h[4];
    var f = h[5];
    var g = h[6];
    var hh = h[7];
    // Eight rounds per pass with the variables renamed instead of shifted, so no register moves are needed.
    for j in 8 {
        let i = j * 8;
        detail_sha256_round(a, b, c, d, e, f, g, hh, SHA256_K[i] + w[i]);
        detail_sha256_round(hh, a, b, c, d, e, f, g, SHA256_K[i + 1] + w[i + 1]);
        detail_sha256_round(g, hh, a, b, c, d, e, f, SHA256_K[i + 2] + w[i + 2]);
        detail_sha256_round(f, g, hh, a, b, c, d, e, SHA256_K[i + 3] + w[i + 3]);
        detail_sha256_round(e, f, g, hh, a, b, c, d, SHA256_K[i + 4] + w[i + 4]);
        detail_sha256_round(d, e, f, g, hh, a, b, c, SHA256_K[i + 5] + w[i + 5]);
        detail_sha256_round(c, d, e, f, g, hh, a, b, SHA256_K[i + 6] + w[i + 6]);
        detail_sha256_round(b, c, d, e, f, g, hh, a, SHA256_K[i + 7] + w[i + 7]);
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

// PBKDF2-HMAC-SHA-256 for a single 32-byte block (all SCRAM-SHA-256 needs): `iterations` rounds over `password` and
// `salt`. The first round goes through the general HMAC; the rest hash a 32-byte message under a key whose pads are
// already absorbed, so each is exactly two compressions of fixed-shape blocks that stay in words, with no byte
// conversion or buffering in the loop.
fn pbkdf2_sha256(password: const u8[:], salt: const u8[:], iterations: i64) -> u8[32] {
    let h = hmac_sha256_new(password);
    let counter: u8[4] = [0, 0, 0, 1];
    let first = hmac_sha256_with(h, salt, counter[..]);
    var u: u32[8] = [0; 8];
    for i in 8 { u[i] = detail_be32(first[..], i * 4); }
    var t = u;
    var msg: u32[16] = [0; 16];
    msg[8] = 0x80000000;
    msg[15] = 768;   // (64-byte pad msg + 32-byte message) * 8 bits
    for _ in 1..iterations {
        for i in 8 { msg[i] = u[i]; }
        var st = h.inner.h;
        detail_sha256_words(st, msg);
        for i in 8 { msg[i] = st[i]; }
        st = h.outer.h;
        detail_sha256_words(st, msg);
        u = st;
        for j in 8 { t[j] = t[j] ^ u[j]; }
    }
    var out: u8[32] = [0; 32];
    for i in 8 {
        out[i * 4] = (t[i] >> 24) as! u8;
        out[i * 4 + 1] = (t[i] >> 16) as! u8;
        out[i * 4 + 2] = (t[i] >> 8) as! u8;
        out[i * 4 + 3] = t[i] as! u8;
    }
    return out;
}
