#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::Path;
use krypton_lib::engine::ransomware::RansomwareDetector;
use krypton_lib::engine::composite_score;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // Test 1: Fuzz is_suspicious_extension with arbitrary path strings
    let valid_utf8 = String::from_utf8_lossy(data);
    let path = Path::new(valid_utf8.as_ref());
    let _ = RansomwareDetector::is_suspicious_extension(path);

    // Test 2: Fuzz composite_score with float-like inputs
    let floats: Vec<f64> = data
        .chunks(8)
        .filter_map(|chunk| {
            if chunk.len() == 8 {
                let arr: [u8; 8] = chunk.try_into().unwrap();
                Some(f64::from_le_bytes(arr))
            } else {
                None
            }
        })
        .collect();

    if floats.len() >= 4 {
        let h = floats[0].clamp(0.0, 1.0);
        let m = floats[1].clamp(0.0, 1.0);
        let b = floats[2].clamp(0.0, 1.0);
        let s = floats[3].clamp(0.0, 1.0);
        let score = composite_score(h, m, b, s);
        assert!((0..=100).contains(&score));
    }
});
