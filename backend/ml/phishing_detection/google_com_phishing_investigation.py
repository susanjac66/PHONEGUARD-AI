
from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd


BASE_DIR = Path(__file__).parent

INPUT_PATH = BASE_DIR / "google_dataset_label_audit.csv"

OUTPUT_PATH = BASE_DIR / "google_com_phishing_investigation.csv"


def analyse_url(url):
    try:
        parsed = urlsplit(str(url))

        hostname = (parsed.hostname or "").lower()
        path = parsed.path or "/"

        segments = [
            segment for segment in path.split("/")
            if segment
        ]

        return pd.Series({
            "hostname": hostname,
            "scheme": parsed.scheme.lower(),
            "path": path,
            "path_length": len(path),
            "path_segments": len(segments),
            "query_present": bool(parsed.query),
            "query_length": len(parsed.query),
            "fragment_present": bool(parsed.fragment),
            "url_length": len(str(url)),
        })

    except Exception:
        return pd.Series({
            "hostname": "",
            "scheme": "",
            "path": "",
            "path_length": 0,
            "path_segments": 0,
            "query_present": False,
            "query_length": 0,
            "fragment_present": False,
            "url_length": len(str(url)),
        })


def main():

    print("\nGOOGLE.COM PHISHING URL INVESTIGATION")
    print("=" * 80)

    if not INPUT_PATH.exists():
        print("ERROR: Experiment 19 audit file not found.")
        return

    df = pd.read_csv(INPUT_PATH)

    required = {"url", "phishing", "registered_domain"}

    if not required.issubset(df.columns):
        print("ERROR: Required columns are missing.")
        print("Available columns:", df.columns.tolist())
        return

    df = df[
        df["registered_domain"].astype(str).str.lower()
        == "google.com"
    ].copy()

    print("\nGoogle.com records:", len(df))

    print("\nOriginal label distribution:")
    print(df["phishing"].value_counts().sort_index())

    features = df["url"].apply(analyse_url)

    df = pd.concat(
        [df.reset_index(drop=True),
         features.reset_index(drop=True)],
        axis=1
    )

    print("\n1. HOSTNAME AND LABEL DISTRIBUTION")
    print("-" * 80)

    print(
        pd.crosstab(
            df["hostname"],
            df["phishing"],
            margins=True
        ).to_string()
    )

    print("\n2. URL STRUCTURE COMPARISON")
    print("-" * 80)

    numeric_columns = [
        "url_length",
        "path_length",
        "path_segments",
        "query_length",
    ]

    print(
        df.groupby("phishing")[numeric_columns]
        .agg(["count", "mean", "median"])
        .round(2)
        .to_string()
    )

    print("\n3. HTTPS AND QUERY USAGE")
    print("-" * 80)

    for column in [
        "scheme",
        "query_present",
        "fragment_present",
    ]:
        print(f"\n{column}:")
        print(
            pd.crosstab(
                df[column],
                df["phishing"],
                margins=True
            ).to_string()
        )

    print("\n4. COMMON URL PATHS")
    print("-" * 80)

    for label, label_name in [
        (0, "LEGITIMATE"),
        (1, "PHISHING"),
    ]:

        subset = df[df["phishing"] == label]

        print(f"\n{label_name}:")

        print(
            subset["path"]
            .value_counts()
            .head(15)
            .to_string()
        )

    print("\n5. HOSTNAME-LEVEL URL LENGTH")
    print("-" * 80)

    print(
        df.groupby(["hostname", "phishing"])["url_length"]
        .agg(["count", "mean", "median"])
        .round(2)
        .to_string()
    )

    df.to_csv(OUTPUT_PATH, index=False)

    print("\nDetailed results saved to:")
    print(OUTPUT_PATH)

    print("\nIMPORTANT:")
    print("This is descriptive analysis, not proof of malicious activity.")
    print("Dataset labels have not been changed.")
    print("The original dataset and production model remain untouched.")

    print("\nINVESTIGATION COMPLETED")


if __name__ == "__main__":
    main()
