namespace pg;

// MD5 (RFC 1321), only for the server's `md5` password method, which hashes the password with MD5 whether we like it
// or not. It is not used for anything else.

// The MD5 sine-table constants (RFC 1321).
let MD5_K: u32[64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
// The MD5 per-round shift amounts (RFC 1321).
let MD5_SHIFT: u32[16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];

// A running MD5 computation, a plain value like `Sha256`.
struct Md5 { h: u32[4], buf: u8[64], used: i64, total: u64 }

// Starts an MD5 computation.
fn md5_new() -> Md5 {
    return Md5 { h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], buf: [0; 64], used: 0, total: 0 };
}

fn detail_rotl(x: u32, n: u32) -> u32 { return (x << n) | (x >> (32 - n)); }

fn detail_le32(d: const u8[:], j: i64) -> u32 {
    let a: u32 = d[j];
    let b: u32 = d[j + 1];
    let c: u32 = d[j + 2];
    let e: u32 = d[j + 3];
    return a | (b << 8) | (c << 16) | (e << 24);
}

fn detail_md5_compress(s: Md5&, data: const u8[:], at: i64) {
    var m: u32[16] = [0; 16];
    for i in 16 { m[i] = detail_le32(data, at + i * 4); }
    var a = s.h[0];
    var b = s.h[1];
    var c = s.h[2];
    var d = s.h[3];
    for i in 64 {
        var f: u32 = 0;
        var g: i64 = 0;
        if i < 16 {
            f = (b & c) | (~b & d);
            g = i;
        } else if i < 32 {
            f = (d & b) | (~d & c);
            g = (5 * i + 1) % 16;
        } else if i < 48 {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | ~d);
            g = (7 * i) % 16;
        }
        let t = d;
        d = c;
        c = b;
        b = b + detail_rotl(a + f + MD5_K[i] + m[g], MD5_SHIFT[(i / 16) * 4 + i % 4]);
        a = t;
    }
    s.h[0] += a;
    s.h[1] += b;
    s.h[2] += c;
    s.h[3] += d;
}

// Adds `data` to the message being hashed.
fn md5_update(s: Md5&, data: const u8[:]) {
    s.total += data.len as u64;
    var i = 0;
    if s.used > 0 {
        while i < data.len && s.used < 64 {
            s.buf[s.used] = data[i];
            s.used++;
            i++;
        }
        if s.used == 64 {
            detail_md5_compress(s, s.buf[..], 0);
            s.used = 0;
        }
    }
    while data.len - i >= 64 {
        detail_md5_compress(s, data, i);
        i += 64;
    }
    while i < data.len {
        s.buf[s.used] = data[i];
        s.used++;
        i++;
    }
}

// Finishes the computation and returns the 16-byte digest.
fn md5_final(s: Md5&) -> u8[16] {
    let bits: u64 = s.total * 8;
    s.buf[s.used] = 0x80;
    s.used++;
    if s.used > 56 {
        while s.used < 64 { s.buf[s.used] = 0; s.used++; }
        detail_md5_compress(s, s.buf[..], 0);
        s.used = 0;
    }
    while s.used < 56 { s.buf[s.used] = 0; s.used++; }
    for i in 8 { s.buf[56 + i] = (bits >> (i * 8)) as! u8; }
    detail_md5_compress(s, s.buf[..], 0);
    s.used = 0;
    var out: u8[16] = [0; 16];
    for i in 4 {
        let v = s.h[i];
        out[i * 4] = v as! u8;
        out[i * 4 + 1] = (v >> 8) as! u8;
        out[i * 4 + 2] = (v >> 16) as! u8;
        out[i * 4 + 3] = (v >> 24) as! u8;
    }
    return out;
}

// The MD5 digest of `data`.
fn md5(data: const u8[:]) -> u8[16] {
    var s = md5_new();
    md5_update(s, data);
    return md5_final(s);
}

fn detail_hex_into(out: u8[..40]&, d: const u8[:]) {
    let digits = "0123456789abcdef";
    for b in d {
        out.push(digits[b >> 4]);
        out.push(digits[b & 15]);
    }
}

// The text a server expects for `md5` password login: "md5" followed by the hex of
// md5(hex(md5(password + user)) + salt). `salt` is the four bytes from the server's request.
fn md5_password(user: const u8[:], password: const u8[:], salt: const u8[:]) -> u8[..40] {
    var s = md5_new();
    md5_update(s, password);
    md5_update(s, user);
    let first = md5_final(s);
    var hex1: u8[..40] = [];
    detail_hex_into(hex1, first[..]);
    var t = md5_new();
    md5_update(t, hex1[..]);
    md5_update(t, salt);
    let second = md5_final(t);
    var out: u8[..40] = [];
    out.append("md5");
    detail_hex_into(out, second[..]);
    return out;
}
