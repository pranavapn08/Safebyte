import pandas as pd

# Load Tranco file
df = pd.read_csv("top-1m.csv", header=None, names=["rank", "domain"])

# Take top 10,000
df_top = df.head(10000)

# Convert to training format
df_top = df_top[["domain"]]
df_top["label"] = 0
df_top.rename(columns={"domain": "url"}, inplace=True)

# Save new file
df_top.to_csv("tranco_top10k.csv", index=False)

print("✅ Top 10K legit domains saved as tranco_top10k.csv")
