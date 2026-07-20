#!/usr/bin/env python3
"""
generate_stub_models.py
=======================
Generates structurally valid ONNX stub models for Krypton Phase 2.
Each model accepts a 1×N float32 input and returns a single float32 score in [0, 1].

Usage:
    python scripts/generate_stub_models.py

Requirements:
    pip install numpy onnx

Once real models are trained (e.g. via scikit-learn + skl2onnx / the EMBER pipeline),
simply overwrite the .onnx files in `src-tauri/models/` — the inference pipeline
handles the swap transparently.
"""

import os
import struct
import numpy as np

try:
    import onnx
    from onnx import helper, TensorProto, numpy_helper
except ImportError:
    print("ERROR: onnx package not found. Run:  pip install onnx")
    raise

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "src-tauri", "models")
os.makedirs(OUTPUT_DIR, exist_ok=True)

MODELS = [
    ("file_classifier.onnx",    10, "file_features"),
    ("process_anomaly.onnx",     8, "process_features"),
    ("network_intrusion.onnx",   6, "network_features"),
]

def make_stub_model(input_dim: int, input_name: str) -> onnx.ModelProto:
    """
    Architecture:
        input (1 × D) → Gemm (linear layer, weights all 1/D) → Sigmoid → output (1 × 1)
    This produces a mean-pooling + sigmoid result, always in [0, 1].
    """
    D = input_dim

    # Weight (1 × D): uniform 1/D  —  output = sigmoid(mean(input))
    W_val = numpy_helper.from_array(
        np.full((1, D), 1.0 / D, dtype=np.float32),
        name="W"
    )
    # Bias: 0
    B_val = numpy_helper.from_array(np.zeros((1,), dtype=np.float32), name="B")

    # Nodes
    gemm = helper.make_node("Gemm", inputs=["input", "W", "B"], outputs=["logit"],
                            transB=1, alpha=1.0, beta=1.0)
    sigmoid = helper.make_node("Sigmoid", inputs=["logit"], outputs=["output"])

    # Graph
    graph = helper.make_graph(
        [gemm, sigmoid],
        "krypton_stub",
        inputs=[helper.make_tensor_value_info("input", TensorProto.FLOAT, [1, D])],
        outputs=[helper.make_tensor_value_info("output", TensorProto.FLOAT, [1, 1])],
        initializer=[W_val, B_val],
    )

    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 17)])
    model.ir_version = 8
    onnx.checker.check_model(model)
    return model


def main():
    for filename, dim, input_name in MODELS:
        out_path = os.path.join(OUTPUT_DIR, filename)
        model = make_stub_model(dim, input_name)
        onnx.save(model, out_path)
        size_kb = os.path.getsize(out_path) / 1024
        print(f"  ✓ {filename}  (dim={dim}, {size_kb:.1f} KB) → {out_path}")

    print("\nAll stub models generated. Drop real models into the same directory to activate ONNX inference.")
    print("Enable with:  cargo build --features ml")


if __name__ == "__main__":
    main()
