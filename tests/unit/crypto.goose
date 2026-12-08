// Known-answer tests for the hash functions behind SCRAM and md5 login.
import aukio from "github.com/nicodes/aukio@v0.2.0";
import aukio_postgres from "../..";
import platform.aukio;
import support from "../support";

fn check(name: const u8[:], got: const u8[:], want: const u8[:]) { check_hex(name, got, want); }

fn main() {
    check("sha256 empty", pg::sha256(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check("sha256 abc", pg::sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check("sha256 two blocks", pg::sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    var s = pg::sha256_new();
    let chunk = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for _ in 10000 { pg::sha256_update(s, chunk[..100]); }
    check("sha256 million a", pg::sha256_final(s), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    check("md5 empty", pg::md5(""), "d41d8cd98f00b204e9800998ecf8427e");
    check("md5 abc", pg::md5("abc"), "900150983cd24fb0d6963f7d28e17f72");
    check("md5 digest", pg::md5("message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
    check("md5 80 digits", pg::md5("12345678901234567890123456789012345678901234567890123456789012345678901234567890"), "57edf4a22be3c955ac49da2e2107b67a");
    let salt: u8[4] = [1, 2, 3, 4];
    let pw = pg::md5_password("alice", "secret", salt[..]);
    check_text("md5 password", pw[..], "md598a0412b9c31436fc53776e863350083");
    check("hmac rfc4231 1", pg::hmac_sha256("\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b", "Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check("hmac rfc4231 2", pg::hmac_sha256("Jefe", "what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    var big: u8[131] = [0xaa; 131];
    check("hmac rfc4231 6", pg::hmac_sha256(big[..], "Test Using Larger Than Block-Size Key - Hash Key First"), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check("pbkdf2 1", pg::pbkdf2_sha256("passwd", "salt", 1), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
    check("pbkdf2 80000", pg::pbkdf2_sha256("Password", "NaCl", 80000), "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56");
    let salt2: u8[8] = [0x3a, 0xb5, 0x1a, 0x7d, 0x6a, 0x4f, 0x5b, 0x0e];
    check("pbkdf2 4096", pg::pbkdf2_sha256("pencil", salt2[..], 4096), "c05f251ecc4a988810d753a9074b473ef83c1f191acb73761ae7850c36e2ad0f");
    finish();
}
