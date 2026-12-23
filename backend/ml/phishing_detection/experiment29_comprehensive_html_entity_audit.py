
import html
import re
import html.entities
import pandas as pd
from pathlib import Path

# --------------------------------------------------
# EXPERIMENT 29
# Comprehensive HTML Entity Audit
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

INPUT_FILE = BASE_DIR / "html_decoding_model_impact.csv"

DETAIL_OUTPUT = (
    BASE_DIR / "experiment29_comprehensive_entity_details.csv"
)

SUMMARY_OUTPUT = (
    BASE_DIR / "experiment29_entity_audit_summary.csv"
)

df = pd.read_csv(INPUT_FILE)

print("=" * 75)
print("EXPERIMENT 29 - COMPREHENSIVE HTML ENTITY AUDIT")
print("=" * 75)

print("\nDATASET INFORMATION")
print("-" * 75)
print("Records loaded:", len(df))

# Build a pattern from Python's HTML5 entity reference table.
# This includes recognised semicolon-terminated and
# semicolonless named entity references.

entity_names = sorted(
    html.entities.html5.keys(),
    key=len,
    reverse=True
)

entity_pattern = re.compile(
    r"&(?:" + "|".join(
        re.escape(name) for name in entity_names
    ) + r"|#(?:[xX][0-9A-Fa-f]+|[0-9]+);?)"
)

def find_decoded_entities(url):
    matches = []

    for match in entity_pattern.finditer(str(url)):
        token = match.group(0)

        if html.unescape(token) != token:
            matches.append(token)

    return matches

# Count entity references in every original URL.
df["decoded_entities"] = df["raw_url"].apply(
    find_decoded_entities
)

df["complete_entity_count"] = (
    df["decoded_entities"].apply(len)
)

df["semicolonless_entity_count"] = (
    df["decoded_entities"].apply(
        lambda items: sum(
            1 for item in items if not item.endswith(";")
        )
    )
)

df["semicolon_terminated_entity_count"] = (
    df["complete_entity_count"]
    - df["semicolonless_entity_count"]
)

df["has_decoded_entity"] = (
    df["complete_entity_count"] > 0
)

# Independently recreate the previous normalization.
df["recreated_decoded_url"] = df["raw_url"].apply(
    lambda url: html.unescape(str(url)).strip()
)

df["decoded_url_matches"] = (
    df["recreated_decoded_url"] == df["decoded_url"]
)

df["normalization_changed_check"] = (
    df["raw_url"] != df["decoded_url"]
)

# Identify records changed without a recognised entity.
df["changed_without_entity"] = (
    df["normalization_changed_check"]
    & ~df["has_decoded_entity"]
)

# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

print("\nCOMPREHENSIVE ENTITY COUNTS")
print("-" * 75)

print("Total recognised decoded entity references:",
      int(df["complete_entity_count"].sum()))

print("Semicolon-terminated references:",
      int(df["semicolon_terminated_entity_count"].sum()))

print("Semicolonless references:",
      int(df["semicolonless_entity_count"].sum()))

print("URLs containing decoded entities:",
      int(df["has_decoded_entity"].sum()))

print("URLs without decoded entities:",
      int((~df["has_decoded_entity"]).sum()))

print("\nNORMALIZATION VERIFICATION")
print("-" * 75)

print("Original normalization changes:",
      int(df["normalization_changed"].sum()))

print("Changes detected independently:",
      int(df["normalization_changed_check"].sum()))

print("Decoded URL matches:",
      int(df["decoded_url_matches"].sum()))

print("Decoded URL mismatches:",
      int((~df["decoded_url_matches"]).sum()))

print("Changed URLs without recognised entities:",
      int(df["changed_without_entity"].sum()))

print("\nSEMICOLONLESS ENTITY RECORDS")
print("-" * 75)

semicolonless_records = df[
    df["semicolonless_entity_count"] > 0
]

print("Records containing semicolonless entities:",
      len(semicolonless_records))

for _, row in semicolonless_records.iterrows():
    print("\nEntity count:", row["semicolonless_entity_count"])
    print("Raw URL:", repr(row["raw_url"]))
    print("Recognised entities:", row["decoded_entities"])

# --------------------------------------------------
# SUMMARY
# --------------------------------------------------

summary = pd.DataFrame([
    {
        "measurement": "Total records",
        "value": len(df)
    },
    {
        "measurement": "Original normalization changes",
        "value": int(df["normalization_changed"].sum())
    },
    {
        "measurement": "Total recognised decoded entities",
        "value": int(df["complete_entity_count"].sum())
    },
    {
        "measurement": "Semicolon-terminated entities",
        "value": int(df["semicolon_terminated_entity_count"].sum())
    },
    {
        "measurement": "Semicolonless entities",
        "value": int(df["semicolonless_entity_count"].sum())
    },
    {
        "measurement": "URLs with decoded entities",
        "value": int(df["has_decoded_entity"].sum())
    },
    {
        "measurement": "Decoded URL mismatches",
        "value": int((~df["decoded_url_matches"]).sum())
    },
    {
        "measurement": "Changed URLs without recognised entities",
        "value": int(df["changed_without_entity"].sum())
    }
])

# Save details without the internal reconstructed URL column.
df.drop(
    columns=["recreated_decoded_url"]
).to_csv(DETAIL_OUTPUT, index=False)

summary.to_csv(SUMMARY_OUTPUT, index=False)

print("\nOUTPUT FILES")
print("-" * 75)
print("Detailed audit:", DETAIL_OUTPUT.name)
print("Summary:", SUMMARY_OUTPUT.name)

print("\nExperiment 29 audit completed.")
print("=" * 75)
