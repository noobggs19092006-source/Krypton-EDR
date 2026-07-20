# Krypton ML Models

This directory holds ONNX model files loaded by the `MlEngine` at runtime.

## Model Files

| File | Input Shape | Description |
|------|-------------|-------------|
| `file_classifier.onnx`    | `[1, 10]` float32 | Malware probability for PE/script files |
| `process_anomaly.onnx`    | `[1, 8]`  float32 | Anomaly score for running processes |
| `network_intrusion.onnx`  | `[1, 6]`  float32 | Intrusion probability for network traffic |

## Feature Vectors

### File (`[1, 10]`)
| Index | Feature | Range |
|-------|---------|-------|
| 0 | entropy / 8 | 0–1 |
| 1 | log10(size+1) / 10 | 0–1 |
| 2 | extension class (0=benign → 1=exec) | 0–1 |
| 3 | MZ header flag | 0/1 |
| 4 | in temp/downloads dir | 0/1 |
| 5 | in system dir | 0/1 |
| 6 | hidden file | 0/1 |
| 7 | double extension | 0/1 |
| 8 | size zero | 0/1 |
| 9 | reserved | 0 |

### Process (`[1, 8]`)
| Index | Feature | Range |
|-------|---------|-------|
| 0 | cpu_pct / 100 | 0–1 |
| 1 | log10(mem_kb+1) / 9 | 0–1 |
| 2 | suspicious name flag | 0/1 |
| 3 | name length / 30 | 0–1 |
| 4–7 | reserved | 0 |

### Network (`[1, 6]`)
| Index | Feature | Range |
|-------|---------|-------|
| 0 | log10(bytes_in+1) / 12 | 0–1 |
| 1 | log10(bytes_out+1) / 12 | 0–1 |
| 2 | log10(pkts_in+1) / 9 | 0–1 |
| 3 | log10(pkts_out+1) / 9 | 0–1 |
| 4 | traffic asymmetry | 0–1 |
| 5 | reserved | 0 |

## Generating Stub Models (Development)

```bash
pip install onnx numpy
python scripts/generate_stub_models.py
```

## Replacing with Real Models

1. Train a classifier using the datasets listed below (outputs a scikit-learn / PyTorch model)
2. Export to ONNX, ensuring output shape is `[1, 1]` with a single probability score
3. Drop the file into this directory with the matching filename
4. Enable ONNX Runtime: `cargo build --features ml`

## Recommended Training Datasets

| Model | Dataset |
|-------|---------|
| `file_classifier.onnx` | [EMBER](https://github.com/elastic/ember) — PE malware features |
| `process_anomaly.onnx` | [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) subset |
| `network_intrusion.onnx` | [CICIoT2023](https://www.unb.ca/cic/datasets/iotdataset-2023.html) |
