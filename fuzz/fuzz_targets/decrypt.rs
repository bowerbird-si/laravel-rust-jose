#![no_main]
use laravel_rust_jose_core::{Key, Limits};
use libfuzzer_sys::fuzz_target;
fuzz_target!(|text: &str| {
    if let Ok(k) = Key::secret(&[7; 32], "", "dir") {
        let _ = Limits::default().decrypt(text, &k, 0, "A256GCM", None);
    }
});
