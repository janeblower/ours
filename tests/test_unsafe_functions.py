"""What tests/unsafe_functions.py counts: functions with unsafe code, outside tests."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from unsafe_functions import count  # noqa: E402

LIB = r'''
// unsafe { } fn comment() {}
fn safe<'a>(x: &'a [u8; 4]) -> char { let _ = ("unsafe { \" }", r#"fn raw() { " }"#); '{' }
fn block(f: fn(u8)) { if true { unsafe { g() } } }
pub unsafe fn declared() {}
unsafe extern "C" fn foreign() { let _ = ('\'', b'\\', '\u{7d}'); }
#[unsafe(no_mangle)]
fn attribute() {}
trait T { fn required(&self) -> [u8; 2]; fn provided(&self) {} }
#[cfg(any(test, feature = "fuzzing"))]
fn also_shipped() {}
#[cfg(test)]
mod hostile;
mod kept;
#[cfg(all(test, feature = "x"))]
#[allow(dead_code)]
fn helper(x: [u8; 2]) { unsafe { g() } }
#[tokio::test(flavor = "multi_thread")]
async fn case() { unsafe { g() } }
#[cfg(test)]
mod tests {
    #[test]
    fn inner() { unsafe { g() } }
}
fn after_the_tests() {}
'''


class UnsafeFunctions(unittest.TestCase):
    def test_functions_outside_tests_are_counted(self):
        unsafe = "fn f() { unsafe { g() } }"
        total, found = count({
            Path("a/src/lib.rs"): LIB,
            Path("a/src/hostile.rs"): unsafe,
            Path("a/src/hostile/deep.rs"): unsafe,
            Path("a/src/kept.rs"): "#[cfg(test)]\nmod vectors;\n" + unsafe,
            Path("a/src/kept/vectors.rs"): unsafe,
        })
        self.assertEqual(found, [
            "a/src/lib.rs: block", "a/src/lib.rs: declared", "a/src/lib.rs: foreign", "a/src/kept.rs: f"])
        self.assertEqual(total, 10)


if __name__ == "__main__":
    unittest.main()
