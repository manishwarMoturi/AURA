import torch
import json
import sys
import time
from pathlib import Path

# 1. Model directory
MODEL_DIR = (
    Path(__file__).resolve().parent
    / "models"
    / "CERT-SLM-v1"
)

sys.path.insert(0, str(MODEL_DIR))

from model import CERTQwen3

print("=" * 50)
print("CERT-SLM-v1 MODEL TESTING")
print("=" * 50)

# 2. Check device
device = torch.device("cpu")

print("PyTorch version:", torch.__version__)
print("CUDA available:", torch.cuda.is_available())
print("Device:", device)

# 3. Load model configuration
with open(MODEL_DIR / "config.json", "r") as file:
    config = json.load(file)

print("\nConfiguration loaded successfully")

# 4. Initialize model architecture
start = time.time()

model = CERTQwen3(config)

print("Model architecture initialized")

# 5. Load pretrained weights
checkpoint = torch.load(
    MODEL_DIR / "cert_qwen3_best_model.pth",
    map_location="cpu",
    weights_only=True
)

print("Checkpoint loaded successfully")

# 6. Extract state dictionary
if "model_state_dict" in checkpoint:
    state_dict = checkpoint["model_state_dict"]

elif "state_dict" in checkpoint:
    state_dict = checkpoint["state_dict"]

else:
    state_dict = checkpoint

# 7. Load weights into model
model.load_state_dict(state_dict, strict=True)

del checkpoint
del state_dict

model.to(device)
model.eval()

print("Pretrained weights loaded successfully")

print(
    "Total loading time:",
    round(time.time() - start, 2),
    "seconds"
)

# 8. Count model parameters
total_params = sum(
    p.numel() for p in model.parameters()
)

print(f"\nTotal parameters: {total_params:,}")

model_size = sum(
    p.numel() * p.element_size()
    for p in model.parameters()
)

print(
    "Model parameter size:",
    round(model_size / (1024 ** 3), 2),
    "GB"
)

# 9. Create sample input
input_ids = torch.tensor(
    [[1, 2, 3, 4]],
    dtype=torch.long,
    device=device
)

attention_mask = torch.ones_like(input_ids)

print("\nInput shape:", input_ids.shape)

# 10. Perform inference
start = time.time()

with torch.inference_mode():
    output = model(
        input_ids,
        attention_mask=attention_mask
    )

inference_time = time.time() - start

# 11. Verify output
print("Output shape:", output.shape)
print(
    "Inference time:",
    round(inference_time, 4),
    "seconds"
)

valid_output = torch.isfinite(output).all().item()

print("Output contains valid values:", valid_output)

expected_shape = (1, config["vocab_size"])

print("\n" + "=" * 50)

if valid_output and tuple(output.shape) == expected_shape:
    print("MODEL SMOKE TEST PASSED")
else:
    print("MODEL SMOKE TEST FAILED")

print("=" * 50)
