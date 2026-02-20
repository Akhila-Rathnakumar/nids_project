import pandas as pd
import numpy as np
from sklearn.model_selection import GroupShuffleSplit

def perform_group_split(df, target_col='Label', group_col='Source IP', train_size=0.8):
    """
    IMPLEMENTS GROUP-BASED SPLIT (To Fix Data Leakage)
    Ensures that no packets from a specific IP in the training set 
    ever appear in the testing set.
    """
    print(f"--- Performing Group-Based Split (Grouped by {group_col}) ---")
    gss = GroupShuffleSplit(n_splits=1, train_size=train_size, random_state=42)
    
    train_idx, test_idx = next(gss.split(df, df[target_col], groups=df[group_col]))
    
    train_df = df.iloc[train_idx]
    test_df = df.iloc[test_idx]
    
    # Verification
    train_ips = set(train_df[group_col].unique())
    test_ips = set(test_df[group_col].unique())
    overlap = train_ips.intersection(test_ips)
    
    print(f"Total Unique IPs: {len(df[group_col].unique())}")
    print(f"Training IPs: {len(train_ips)}")
    print(f"Testing IPs: {len(test_ips)}")
    print(f"IP Overlap Leakage: {len(overlap)} (Target: 0)")
    
    return train_df, test_df

def perform_time_split(df, time_col='Timestamp', split_ratio=0.8):
    """
    IMPLEMENTS TIME-BASED SPLIT (The Gold Standard)
    Trains on the past, tests on the future.
    """
    print(f"--- Performing Time-Based Split ---")
    # Convert to datetime if not already
    df[time_col] = pd.to_datetime(df[time_col])
    df = df.sort_values(by=time_col)
    
    split_idx = int(len(df) * split_ratio)
    train_df = df.iloc[:split_idx]
    test_df = df.iloc[split_idx:]
    
    print(f"Training Window: {train_df[time_col].min()} to {train_df[time_col].max()}")
    print(f"Testing Window: {test_df[time_col].min()} to {test_df[time_col].max()}")
    
    return train_df, test_df

if __name__ == "__main__":
    print("NIDS Scientific Validation Suite Loaded.")
    print("Use these functions during retraining to ensure zero data leakage.")
