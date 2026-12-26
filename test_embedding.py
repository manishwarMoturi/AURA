from sentence_transformers import SentenceTransformer
import time

start = time.time()

# Load pretrained model locally
model = SentenceTransformer(
    "./models/all-MiniLM-L6-v2",
    device="cpu",
    local_files_only=True
)
print("Model loaded successfully")
print("Loading time:", round(time.time() - start, 2), "seconds")

activities = [
    "Employee copied confidential files to USB after office hours",
    "User transferred sensitive documents to an external USB device",
    "Employee logged in during normal working hours",
    "Employee sent an email to an external email address"
]

# Generate embeddings
embeddings = model.encode(
    activities,
    normalize_embeddings=True
)
print("\nEmbedding shape:", embeddings.shape)

# Calculate similarity
similarities = model.similarity(embeddings, embeddings)
print("\nSimilarity matrix:")
print(similarities)

print("\nSimilar activities to Activity 1:")
for i, activity in enumerate(activities):
    print(f"  [{similarities[0][i]:.4f}] {activity}")
