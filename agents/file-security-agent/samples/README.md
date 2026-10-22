# 🧪 Test Samples Directory

This directory contains safe, synthetic test artifacts to test the **Universal SOC AI Malware Investigator** without running dangerous payloads.

---

## 📁 Sample Files Overview

| File Name | Format | Description | Expected Verdict |
| :--- | :--- | :--- | :--- |
| `eicar_test.txt` | Plain Text | International Standard Antivirus Test String | 🚨 CRITICAL (Standard Test Match) |
| `sample_clean.txt` | Plain Text | Benign text note | ✅ BENIGN / CLEAN ARTIFACT |

---

## 💡 How to Test

1. Launch the platform: `streamlit run app.py`
2. Open the sidebar and click **Browse files** under "Upload Custom File".
3. Select any file from this `samples/` directory or upload your own document/binary.
4. Click **"🚀 UNLEASH AI INVESTIGATION AGENT"** to run the complete forensic pipeline.
