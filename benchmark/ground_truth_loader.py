
import csv
from pathlib import Path

# CSV file location
CSV_FILE = Path(__file__).parent / "ground_truth.csv"

REQUIRED_COLUMNS = {
    "Risk_ID",
    "Risk_Class",
    "Test_Procedure",
    "Evidence_To_Record",
    "Variant",
    "Configuration",
    "Expected_Result",
    "Ground_Truth_Label"
}


def load_ground_truth():
    if not CSV_FILE.exists():
        raise FileNotFoundError(
            f"Ground truth file not found: {CSV_FILE}"
        )

    with open(CSV_FILE, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        if not REQUIRED_COLUMNS.issubset(reader.fieldnames or []):
            raise ValueError("CSV is missing required columns")

        test_cases = list(reader)

    if len(test_cases) != 12:
        raise ValueError(
            f"Expected 12 test cases, found {len(test_cases)}"
        )

    for case in test_cases:
        if case["Variant"] not in {"KNOWN_GOOD", "KNOWN_BAD"}:
            raise ValueError("Invalid test variant")

        if case["Ground_Truth_Label"] not in {
            "SAFE", "VULNERABLE"
        }:
            raise ValueError("Invalid ground-truth label")

    return test_cases


if __name__ == "__main__":
    cases = load_ground_truth()

    print("Ground Truth Loaded Successfully!")
    print("Total Test Cases:", len(cases))

    print(
        "Known Good:",
        sum(c["Variant"] == "KNOWN_GOOD" for c in cases)
    )

    print(
        "Known Bad:",
        sum(c["Variant"] == "KNOWN_BAD" for c in cases)
    )

    print("\nTest Cases:")

    for case in cases:
        print(
            case["Risk_ID"],
            case["Variant"],
            case["Ground_Truth_Label"]
        )
