import os
from pathlib import Path

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.ticker import MaxNLocator

EXPANDED_DATASET = "expanded_vuln_dataset.csv"
COMPACT_DATASET = "compact_vuln_dataset.csv"
OUTPUT_DIR = "eda_outputs"

os.makedirs(OUTPUT_DIR, exist_ok=True)

sns.set_theme(style="whitegrid", context="talk")
plt.rcParams.update(
    {
        "figure.figsize": (14, 8),
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.titleweight": "bold",
        "axes.labelweight": "bold",
        "figure.autolayout": True,
        "font.size": 12,
    }
)
PALETTE = "mako"


def save_plot(filename: str):
    path = os.path.join(OUTPUT_DIR, filename)
    plt.savefig(path, dpi=300, bbox_inches="tight")
    print(f"[+] Saved plot -> {path}")
    plt.show()
    plt.close()


expanded_path = Path(EXPANDED_DATASET)
compact_path = Path(COMPACT_DATASET)

df = pd.read_csv(expanded_path)
print(df.head())

# df.columns = [c.strip().lower() for c in df.columns]

for col in ["date", "commit_date"]:
    if col in df.columns:
        df[col] = pd.to_datetime(df[col], errors="coerce")
# for col in ["package", "alias", "vfcs"]:
#     if col in df.columns:
#         df[col] = df[col].astype(str).str.strip()

# Empty strings to NaN
for col in ["vfcs", "commit_date"]:
    if col in df.columns:
        df[col] = df[col].replace({"": np.nan, "nan": np.nan})

# feature engineering
df["has_vfc"] = df["vfcs"].notna()
df["has_commit_date"] = df["commit_date"].notna()

# difference between publication and actual fix
if "date" in df.columns and "commit_date" in df.columns:
    df["fix_lag_days"] = (df["date"] - df["commit_date"]).dt.days

# description length
if "description" in df.columns:
    df["description_length"] = df["description"].astype(str).apply(len)
    df["word_count"] = df["description"].astype(str).apply(lambda x: len(x.split()))

# extract year/month
if "date" in df.columns:
    df["vuln_year"] = df["date"].dt.year
    df["vuln_month"] = df["date"].dt.month

if "commit_date" in df.columns:
    df["commit_year"] = df["commit_date"].dt.year

print("\n================ DATASET INFO ================")
print(df.info())

print("\n================ MISSING VALUES ================")
print(df.isnull().sum())

print("\n================ DUPLICATE ROWS ================")
print(f"Duplicate rows: {df.duplicated().sum()}")

print("\n================ DESCRIPTIVE STATISTICS ================")
print(df.describe(include="all"))

# important stats
total_vulns = len(df)
unique_packages = df["package"].nunique()
packages_with_vulns = df[df["package"].notna()]["package"].nunique()
with_vfc = df["has_vfc"].sum()
with_found_commit = df["has_commit_date"].sum()

print("\n================ METRICS ================")
print(f"Total vulnerability records           : {total_vulns}")
print(f"Unique packages                       : {unique_packages}")
print(f"Packages with vulnerabilities         : {packages_with_vulns}")
print(f"Vulnerabilities with VFCs             : {with_vfc}")
print(f"VFCs found in repositories            : {with_found_commit}")
print(f"VFC recovery rate                     : {(with_found_commit / max(with_vfc, 1)) * 100:.2f}%")

valid_lags = df["fix_lag_days"].dropna()
if len(valid_lags) > 0:
    print("\n================ FIX LAG STATISTICS ================")
    print(f"Mean lag (days)   : {valid_lags.mean():.2f}")
    print(f"Median lag (days) : {valid_lags.median():.2f}")
    try:
        print(f"Mode lag (days)   : {valid_lags.mode().iloc[0]:.2f}")
    except Exception:
        print("Mode lag (days)   : Could not determine")
    print(f"Std deviation     : {valid_lags.std():.2f}")
    print(f"Min lag           : {valid_lags.min():.2f}")
    print(f"Max lag           : {valid_lags.max():.2f}")

# top packages with reported vulnerabilities
package_counts = (
    df["package"]
    .value_counts()
    .sort_values(ascending=False)
)
print("\n================ TOP 10 PACKAGES ================")
print(package_counts.head(10))

# EXPORT
summary_metrics = {
    "total_vulnerabilities": total_vulns,
    "unique_packages": unique_packages,
    "packages_with_vulnerabilities": packages_with_vulns,
    "vulnerabilities_with_vfcs": int(with_vfc),
    "vfcs_found_in_repo": int(with_found_commit),
    "vfc_recovery_rate_percent": round((with_found_commit / max(with_vfc, 1)) * 100, 2),
}
if len(valid_lags) > 0:
    summary_metrics.update(
        {
            "mean_fix_lag_days": round(valid_lags.mean(), 2),
            "median_fix_lag_days": round(valid_lags.median(), 2),
            "std_fix_lag_days": round(valid_lags.std(), 2),
            "min_fix_lag_days": round(valid_lags.min(), 2),
            "max_fix_lag_days": round(valid_lags.max(), 2),
        }
    )
metrics_df = pd.DataFrame([summary_metrics])
metrics_df.to_csv(os.path.join(OUTPUT_DIR, "summary_metrics.csv"), index=False)

# VISUALIZATIONS

# Top 10 vulnerable packages
plt.figure(figsize=(16, 8))
ax = sns.barplot(
    x=package_counts.head(10).values,
    y=package_counts.head(10).index,
    palette=PALETTE,
)
ax.set_title("Top 10 Packages by Vulnerability Count", fontsize=20)
ax.set_xlabel("Number of Vulnerabilities")
ax.set_ylabel("Package")
save_plot("top_10_packages.png")

# Vulnerability distribution across packages
plt.figure(figsize=(14, 8))
sns.histplot(package_counts.values, bins=50, kde=True)
plt.title("Distribution of Vulnerabilities per Package", fontsize=20)
plt.xlabel("Vulnerabilities per Package")
plt.ylabel("Frequency")
save_plot("vulnerability_distribution_per_package.png")

# VFC availability pie chart
plt.figure(figsize=(10, 10))
labels = ["Has VFC", "No VFC"]
sizes = [with_vfc, total_vulns - with_vfc]
plt.pie(
    sizes,
    labels=labels,
    autopct="%1.1f%%",
    startangle=140,
    colors=['#00B074', '#1E7B75', '#3A506B', '#7D8D9D'],
    wedgeprops={"edgecolor": "white", "linewidth": 1.5},
    textprops={'fontsize': 12, 'color': '#111A2E'},  # Dark text for white background
)
plt.title("Availability of Vulnerability Fixing Commits", fontsize=20)
save_plot("vfc_availability.png")

# Found vs not found VFCs
plt.figure(figsize=(10, 6))
status_counts = pd.Series(
{
    "Found in Repo": with_found_commit,
    "Missing Commit Date": total_vulns - with_found_commit,
}
)
ax = sns.barplot(
x = status_counts.index,
y = status_counts.values,
palette = "crest",
)
for i, v in enumerate(status_counts.values):
    ax.text(i, v + 1, str(v), ha="center", fontweight="bold")
plt.title("Repository Recovery Status of VFCs", fontsize=20)
plt.ylabel("Count")
save_plot("vfc_repo_recovery_status.png")

# Fix lag distribution
if len(valid_lags) > 0:
    plt.figure(figsize=(15, 8))
sns.histplot(valid_lags, bins=60, kde=True)
plt.axvline(valid_lags.mean(), linestyle="--", linewidth=2, label=f"Mean = {valid_lags.mean():.1f}")
plt.axvline(valid_lags.median(), linestyle=":", linewidth=2, label=f"Median = {valid_lags.median():.1f}")
plt.title("Distribution of Fix Lag (Publication Date - Commit Date)", fontsize=20)
plt.xlabel("Lag (days)")
plt.ylabel("Frequency")
plt.legend()
save_plot("fix_lag_distribution.png")

# Boxplot of fix lag
if len(valid_lags) > 0:
    plt.figure(figsize=(14, 4))
sns.boxplot(x=valid_lags, palette="magma")
plt.title("Fix Lag Boxplot (Outlier Detection)", fontsize=20)
plt.xlabel("Lag (days)")
save_plot("fix_lag_boxplot.png")

# Vulnerabilities over time
if "date" in df.columns:
    yearly_counts = df.groupby("vuln_year").size()
plt.figure(figsize=(16, 8))
ax = sns.lineplot(
x = yearly_counts.index,
y = yearly_counts.values,
marker = "o",
linewidth = 3,
)
ax.xaxis.set_major_locator(MaxNLocator(integer=True))
plt.title("Vulnerabilities Published Over Time", fontsize=20)
plt.xlabel("Year")
plt.ylabel("Number of Vulnerabilities")
save_plot("vulnerabilities_over_time.png")

# Commit fixes over time
if "commit_year" in df.columns:
    commit_year_counts = df["commit_year"].value_counts().sort_index()
plt.figure(figsize=(16, 8))
sns.lineplot(
x = commit_year_counts.index,
y = commit_year_counts.values,
marker = "o",
linewidth = 3,
)
plt.title("Fix Commits Over Time", fontsize=20)
plt.xlabel("Commit Year")
plt.ylabel("Number of Fix Commits")
save_plot("fix_commits_over_time.png")

# Description length analysis
if "description_length" in df.columns:
    plt.figure(figsize=(15, 8))
sns.histplot(df["description_length"], bins=60, kde=True)
plt.title("Distribution of Vulnerability Description Length", fontsize=20)
plt.xlabel("Description Length (characters)")
plt.ylabel("Frequency")
save_plot("description_length_distribution.png")

# Word count distribution
if "word_count" in df.columns:
    plt.figure(figsize=(15, 8))
sns.histplot(df["word_count"], bins=60, kde=True)
plt.title("Distribution of Vulnerability Description Word Counts", fontsize=20)
plt.xlabel("Word Count")
plt.ylabel("Frequency")
save_plot("description_word_count_distribution.png")

# Correlation heatmap
numeric_cols = df.select_dtypes(include=[np.number]).columns
if len(numeric_cols) > 1:
    plt.figure(figsize=(12, 10))
corr = df[numeric_cols].corr(numeric_only=True)
sns.heatmap(
corr,
annot = True,
cmap = sns.diverging_palette(20, 150, s=85, l=50, sep=10, as_cmap=True),  # "coolwarm",
fmt = ".2f",
square = True,
linewidths = 0.5,
)
plt.title("Correlation Heatmap", fontsize=20)
save_plot("correlation_heatmap.png")

# Top packages with valid fix commits
valid_fix_pkg = (
df[df["has_commit_date"]]
.groupby("package")
.size()
.sort_values(ascending=False)
.head(10)
)
if len(valid_fix_pkg) > 0:
    plt.figure(figsize=(16, 8))
sns.barplot(
x = valid_fix_pkg.values,
y = valid_fix_pkg.index,
palette = "viridis",
)
plt.title("Top Packages with Valid Fix Commits", fontsize=20)
plt.xlabel("Count")
plt.ylabel("Package")
save_plot("top_packages_valid_fix_commits.png")

# Monthly vulnerability trend
if "vuln_month" in df.columns:
    monthly_counts = df.groupby("vuln_month").size()
plt.figure(figsize=(14, 7))
sns.lineplot(
x = monthly_counts.index,
y = monthly_counts.values,
marker = "o",
linewidth = 3,
)
plt.title("Monthly Vulnerability Publication Trend", fontsize=20)
plt.xlabel("Month")
plt.ylabel("Vulnerability Count")
save_plot("monthly_vulnerability_trend.png")

# ADDITIONAL METRICS
print("\n================ ADDITIONAL USEFUL METRICS ================")

# Top 1% most vulnerable packages
if len(package_counts) > 0:
    threshold = np.percentile(package_counts.values, 99)
extreme_packages = package_counts[package_counts >= threshold]
print(f"Packages in top 1% vulnerability count: {len(extreme_packages)}")

# Average vulnerabilities per package
avg_vulns_per_package = package_counts.mean()
print(f"Average vulnerabilities per package: {avg_vulns_per_package:.2f}")

# Median vulnerabilities per package
median_vulns_per_package = package_counts.median()
print(f"Median vulnerabilities per package: {median_vulns_per_package:.2f}")

# Percentage with fixes
fix_percentage = (with_found_commit / total_vulns) * 100
print(f"Percentage with recoverable fixes: {fix_percentage:.2f}%")

# Negative lag analysis
if len(valid_lags) > 0:
    negative_lag = (valid_lags < 0).sum()
print(f"Negative lag entries (commit after publication): {negative_lag}")

# Longest delay vulnerabilities
if "fix_lag_days" in df.columns:
    longest_delays = (
df[["alias", "package", "fix_lag_days"]]
.sort_values("fix_lag_days", ascending=False)
.head(10)
)
longest_delays.to_csv(
os.path.join(OUTPUT_DIR, "top_10_longest_fix_delays.csv"),
index = False,
)
print("\nTop 10 longest fix delays saved.")

enriched_path = os.path.join(OUTPUT_DIR, "enriched_vulnerability_dataset.csv")
df.to_csv(enriched_path, index=False)

# ============================================================
# SUGGESTED FUTURE ANALYSES
# ============================================================
print("\n================ RECOMMENDED FUTURE ANALYSES ================")
print("1. CVE severity correlation with fix lag")
print("2. Repository popularity vs vulnerability density")
print("3. NLP topic modeling on vulnerability descriptions")
print("4. Temporal clustering of vulnerability disclosure waves")
print("5. Detection of packages with recurring vulnerability patterns")
print("6. Vulnerability family classification using embeddings")
print("7. Commit diff complexity vs fix lag")
print("8. Survival analysis for vulnerability remediation time")
print("9. Network analysis of shared vulnerable dependencies")
print("10. ML models predicting whether a VFC can be recovered")

print("\nEDA COMPLETE.")
