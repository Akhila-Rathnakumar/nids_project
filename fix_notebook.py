import json
import os

NOTEBOOK_PATH = "Threat_ddos_final_training.ipynb"

def fix_notebook():
    with open(NOTEBOOK_PATH, "r", encoding="utf-8") as f:
        nb = json.load(f)

    cells = nb["cells"]
    
    # 1. FIX DATA LOADING CELL (Prevent Leakage)
    # ------------------------------------------------------------------
    # We look for the cell that loops over files and does 'pd.read_csv'
    for cell in cells:
        if cell["cell_type"] == "code":
            source = "".join(cell["source"])
            if "pd.read_csv" in source and "dfs.append(df_part)" in source:
                print("Found Data Loading Cell...")
                new_source = []
                lines = cell["source"]
                for line in lines:
                    new_source.append(line)
                    # Insert the leakage-safe logic right after setting 'day'
                    if "df_part['day'] = f.split('.')[0]" in line:
                        indent = "        "
                        new_source.append(f"\n{indent}# FIXED: Calculate context per-day to prevent future leakage (Scientific Validity)\n")
                        new_source.append(f"{indent}df_part['src_ip_fan_in'] = df_part.groupby('Destination IP')['Source IP'].transform('nunique')\n")
                        new_source.append(f"{indent}df_part['dst_port_fan_out'] = df_part.groupby('Source IP')['Destination Port'].transform('nunique')\n")
                
                cell["source"] = new_source
                print("✅ Injected per-day feature calculation.")

    # 2. FIX FEATURE ENGINEERING CELL (Remove Global Transform & Update Features)
    # ------------------------------------------------------------------
    for cell in cells:
        if cell["cell_type"] == "code":
            source = "".join(cell["source"])
            if "Engineering Contextual" in source and "FEATURES =" in source:
                print("Found Feature Engineering Cell...")
                new_source = []
                lines = cell["source"]
                
                # We need to rebuild this cell's source to remove the bad lines and update the list
                skip_mode = False
                for line in lines:
                    # Skip the old global transform lines
                    if "df.groupby('Destination IP')" in line or "df.groupby('Source IP')" in line:
                        continue
                    
                    # Replace the FEATURES list definition
                    if "FEATURES = [" in line or (line.strip().startswith('"') and len(line) < 50):
                         # detected start or middle of list. We will overwrite the whole list block.
                        continue
                    
                    if "]" in line and "FEATURES" not in line: # End of list
                        continue

                    # Just keep normal lines
                    new_source.append(line)
                
                # Now append the correct, full feature list at the end (before the final print/dump)
                # We interpret where to insert it.
                # Actually, rewriting the whole cell source is cleaner.
                
                full_cell_content = [
                    "print(\"🔧 Engineering Contextual & Behavioral Features...\")\n",
                    "\n",
                    "# 1. Contextual Features (Computed in Load Step to be Leakage-Safe)\n",
                    "# df['src_ip_fan_in'] = ... (Done per-day)\n",
                    "\n",
                    "# 2. Normalized Flow Statistics\n",
                    "df['duration'] = df['Flow Duration'] / 1000000\n",
                    "df['packet_count'] = df['Total Fwd Packets']\n",
                    "df['byte_count'] = df['Total Length of Fwd Packets']\n",
                    "df['packet_rate'] = df['packet_count'] / df['duration'].replace(0, 0.001)\n",
                    "df['byte_rate'] = df['byte_count'] / df['duration'].replace(0, 0.001)\n",
                    "\n",
                    "# 3. Payload-to-Header Ratio\n",
                    "df['payload_header_ratio'] = df['byte_count'] / (df['packet_count'] * 40).replace(0, 1)\n",
                    "\n",
                    "# 4. Protocol One-Hot Encoding\n",
                    "PROTO_COL = \"Protocol\" if \"Protocol\" in df.columns else \"protocol\"\n",
                    "df[\"proto_tcp\"]  = (df[PROTO_COL] == 6).astype(int)\n",
                    "df[\"proto_udp\"]  = (df[PROTO_COL] == 17).astype(int)\n",
                    "df[\"proto_icmp\"] = (df[PROTO_COL] == 1).astype(int)\n",
                    "\n",
                    "df.replace([np.inf, -np.inf], 0, inplace=True)\n",
                    "df.fillna(0, inplace=True)\n",
                    "\n",
                    "# FULL 11-Feature Set for Scientific Validity\n",
                    "FEATURES = [\n",
                    "    \"duration\", \"packet_count\", \"byte_count\", \"packet_rate\", \"byte_rate\", \n",
                    "    \"proto_tcp\", \"proto_udp\", \"proto_icmp\",\n",
                    "    \"src_ip_fan_in\", \"dst_port_fan_out\", \"payload_header_ratio\"\n",
                    "]\n",
                    "\n",
                    "print(\"✅ Feature Engineering Complete.\")\n",
                    "FEATURES = list(FEATURES)\n",
                    "joblib.dump(FEATURES, f\"{MODEL_DIR}/feature_order.pkl\")"
                ]
                cell["source"] = full_cell_content
                print("✅ Rewrote Feature Engineering cell.")

    with open(NOTEBOOK_PATH, "w", encoding="utf-8") as f:
        json.dump(nb, f, indent=2)
    print("🚀 Notebook Audit Fixes Applied!")

if __name__ == "__main__":
    fix_notebook()
