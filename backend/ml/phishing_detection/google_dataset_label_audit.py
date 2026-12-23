
from pathlib import Path
import pandas as pd
import tldextract

DATASET_PATH = (
    Path(__file__).parent
    / "dataset"
    / "PhishFusion.csv"
)


def is_google_hosted(url):
    try:
        hostname = tldextract.extract(str(url)).fqdn.lower()

        google_domains = (
            "google.com",
            "googleusercontent.com",
            "googleapis.com",
            "googlehosted.com",
            "blogspot.com",
            "firebaseapp.com",
            "web.app",
        )

        return any(
            hostname == domain or hostname.endswith("." + domain)
            for domain in google_domains
        )
    except Exception:
        return False


def main():
    print("\nGOOGLE DATASET LABEL AUDIT")
    print("=" * 80)

    df = pd.read_csv(DATASET_PATH)

    print("Original dataset records:", len(df))

    df = df.drop_duplicates(
        subset="url"
    ).reset_index(drop=True)

    print("After removing duplicates:", len(df))

    df["google_hosted"] = df["url"].apply(is_google_hosted)

    google_df = df[df["google_hosted"]].copy()

    print("\nGoogle-hosted URL records:", len(google_df))

    if google_df.empty:
        print("No Google-hosted URLs found.")
        return

    print("\nLABEL DISTRIBUTION")
    print("-" * 80)

    print(
        google_df["phishing"]
        .value_counts()
        .rename(index={0: "Legitimate", 1: "Phishing"})
    )

    print("\nLABEL DISTRIBUTION BY GOOGLE DOMAIN")
    print("-" * 80)

    google_df["registered_domain"] = google_df["url"].apply(
        lambda url: tldextract.extract(str(url)).registered_domain
    )

    print(
        pd.crosstab(
            google_df["registered_domain"],
            google_df["phishing"]
        ).to_string()
    )

    print("\nSAMPLE PHISHING URLS")
    print("-" * 80)

    print(
        google_df[google_df["phishing"] == 1]["url"]
        .head(20)
        .to_string(index=False)
    )

    print("\nSAMPLE LEGITIMATE URLS")
    print("-" * 80)

    print(
        google_df[google_df["phishing"] == 0]["url"]
        .head(20)
        .to_string(index=False)
    )

    output_path = Path(__file__).parent / "google_dataset_label_audit.csv"

    google_df.to_csv(output_path, index=False)

    print("\nAudit saved:", output_path)

    print("\nIMPORTANT:")
    print("This audit does not modify the original dataset.")
    print("Dataset labels are not automatically assumed to be incorrect.")

    print("\nAUDIT COMPLETED")


if __name__ == "__main__":
    main()
