#![no_main]

use libfuzzer_sys::fuzz_target;
use boreal::Compiler;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // Treat fuzz input as a potential YARA rule string
    if let Ok(rule_str) = std::str::from_utf8(data) {
        let mut compiler = Compiler::new();
        // Compilation may fail gracefully — we just verify no panic
        let _ = compiler.add_rules_str(rule_str);
    }
});
