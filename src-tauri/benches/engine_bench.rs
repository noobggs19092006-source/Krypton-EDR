use criterion::{black_box, criterion_group, criterion_main, Criterion};
use krypton_lib::engine::ransomware::RansomwareDetector;
use std::path::PathBuf;

fn bench_ransomware_extension(c: &mut Criterion) {
    let path = PathBuf::from("C:\\Users\\test\\Desktop\\important_document.docx.encrypted");
    
    c.bench_function("ransomware_extension_check", |b| {
        b.iter(|| {
            let _ = RansomwareDetector::is_suspicious_extension(black_box(&path));
        })
    });
}

fn bench_vss_check(c: &mut Criterion) {
    let process_name = "vssadmin.exe";
    let cmdline = vec!["vssadmin".to_string(), "delete".to_string(), "shadows".to_string(), "/all".to_string()];
    
    c.bench_function("vss_deletion_check", |b| {
        b.iter(|| {
            let _ = RansomwareDetector::is_vss_deletion(black_box(process_name), black_box(&cmdline));
        })
    });
}

// Note: Full engine bench requires async runtime and Database mock, 
// so we focus on pure CPU-bound heuristics for Criterion.

criterion_group!(benches, bench_ransomware_extension, bench_vss_check);
criterion_main!(benches);
