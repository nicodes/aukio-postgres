// Helpers shared by the unit test programs.

var failures: i64 = 0;

fn hex(d: const u8[:]) -> u8[..512] {
    var out: u8[..512] = [];
    let digits = "0123456789abcdef";
    for b in d {
        out.push(digits[b >> 4]);
        out.push(digits[b & 15]);
    }
    return out;
}

fn check_hex(name: const u8[:], got: const u8[:], want: const u8[:]) {
    let h = hex(got);
    if h[..] == want {
        print("ok ", name);
    } else {
        print("FAIL ", name, "\n  got  ", h[..], "\n  want ", want);
        failures++;
    }
}

fn check(name: const u8[:], ok: bool) {
    if ok {
        print("ok ", name);
    } else {
        print("FAIL ", name);
        failures++;
    }
}

fn check_int(name: const u8[:], got: i64, want: i64) {
    if got == want {
        print("ok ", name);
    } else {
        print("FAIL ", name, " got ", got, " want ", want);
        failures++;
    }
}

fn check_text(name: const u8[:], got: const u8[:], want: const u8[:]) {
    if got == want {
        print("ok ", name);
    } else {
        print("FAIL ", name, " got '", got, "' want '", want, "'");
        failures++;
    }
}

fn finish() {
    if failures > 0 {
        print(failures, " failures");
        assert(false);
    }
}
