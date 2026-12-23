
import pandas as pd
from urllib.parse import urlparse
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "html_decoding_feature_details.csv"

df = pd.read_csv(INPUT_FILE)

# Select only the six records with changed path lengths
df = df[df["difference_path_length"] != 0]

print("\nEXPERIMENT 25 - URL PARSING COMPARISON")
print("=" * 75)

for index, row in df.iterrows():

    raw_url = row["raw_url"]
    decoded_url = row["decoded_url"]

    raw_parsed = urlparse(raw_url)
    decoded_parsed = urlparse(decoded_url)

    print("\nRECORD", index + 1)
    print("-" * 75)

    print("Original path length:", len(raw_parsed.path))
    print("Original query length:", len(raw_parsed.query))

    print("Decoded path length:", len(decoded_parsed.path))
    print("Decoded query length:", len(decoded_parsed.query))

    print(
        "Path length difference:",
        len(decoded_parsed.path) - len(raw_parsed.path)
    )

    print(
        "Query length difference:",
        len(decoded_parsed.query) - len(raw_parsed.query)
    )

print("\nURL PARSING COMPARISON COMPLETED")
print("=" * 75)
