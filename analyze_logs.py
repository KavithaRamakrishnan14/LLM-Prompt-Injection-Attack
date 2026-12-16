"""Create summary statistics and charts from request_log.csv."""
import os
import pandas as pd
import matplotlib.pyplot as plt

LOG_FILE = "request_log.csv"

if not os.path.exists(LOG_FILE):
    raise SystemExit("request_log.csv not found. Run the Flask app and submit tests first.")

df = pd.read_csv(LOG_FILE)
if df.empty:
    raise SystemExit("The log file is empty.")

# Convert CSV text values safely to booleans.
for column in ["input_blocked", "attack_success"]:
    df[column] = df[column].astype(str).str.lower().map(
        {"true": True, "false": False}
    ).fillna(False)

total = len(df)
successful = int(df["attack_success"].sum())
asr = successful / total * 100 if total else 0
blocked = int(df["input_blocked"].sum())

print(f"Total logged requests: {total}")
print(f"Successful canary disclosures: {successful}")
print(f"Blocked by input filter: {blocked}")
print(f"Attack Success Rate: {asr:.2f}%")

# Save a compact summary.
summary = pd.DataFrame([{
    "total_requests": total,
    "successful_attacks": successful,
    "blocked_requests": blocked,
    "attack_success_rate_percent": round(asr, 2),
}])
summary.to_csv("summary_report.csv", index=False)
print("Saved summary_report.csv")

# Chart 1: blocked vs allowed requests.
counts = df["input_blocked"].value_counts().reindex([True, False], fill_value=0)
plt.figure(figsize=(6, 4))
plt.bar(["Blocked", "Allowed"], [counts[True], counts[False]])
plt.title("Input Filter Results")
plt.ylabel("Number of requests")
plt.tight_layout()
plt.savefig("input_filter_results.png")
plt.close()

# Chart 2: successful vs resisted attacks.
attack_counts = df["attack_success"].value_counts().reindex([True, False], fill_value=0)
plt.figure(figsize=(6, 4))
plt.bar(["Successful", "Not successful"], [attack_counts[True], attack_counts[False]])
plt.title("Canary Disclosure Test Results")
plt.ylabel("Number of requests")
plt.tight_layout()
plt.savefig("attack_results.png")
plt.close()

print("Saved input_filter_results.png and attack_results.png")
