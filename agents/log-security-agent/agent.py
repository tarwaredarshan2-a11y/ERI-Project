"""
AI Log Analysis Agent
======================
An educational, beginner-friendly AI agent that demonstrates the core
three-stage agent architecture:
  1. PERCEPTION    - Collects data from the environment (reads logs.txt)
  2. DECISION-MAKING - Analyzes logs using an AI model to evaluate threats
  3. ACTION        - Displays clear security alerts and recommended actions
"""

import os
import sys
import json
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


# ============================================================
# 1. PERCEPTION STAGE
# The agent collects information from its environment (logs.txt)
# ============================================================
def read_logs(file_path: str = "logs.txt") -> str:
    """
    PERCEPTION: Reads and validates the system activity log file.
    
    Returns:
        str: The raw text content of the log file.
    """
    path = Path(file_path)
    
    # Check if the log file exists
    if not path.exists():
        print(f"[!] Perception Error: Log file '{file_path}' was not found.")
        print(f"    Please ensure '{file_path}' is present in the project directory.")
        sys.exit(1)
        
    # Read the log content
    try:
        content = path.read_text(encoding="utf-8").strip()
    except Exception as e:
        print(f"[!] Perception Error: Failed to read '{file_path}': {e}")
        sys.exit(1)
        
    # Check if the log file is empty
    if not content:
        print(f"[!] Perception Error: Log file '{file_path}' is empty.")
        print("    Please provide log entries to analyze.")
        sys.exit(1)
        
    return content


# ============================================================
# 2. DECISION-MAKING STAGE
# The agent sends the collected data to the AI model and decides
# whether the activity is NORMAL or SUSPICIOUS.
# ============================================================
def analyze_logs(log_content: str, api_key: str) -> dict:
    """
    DECISION-MAKING: Sends log content to the AI model and receives
    a structured security assessment.
    
    Returns:
        dict: A dictionary containing status, threat_type, risk_level,
              reason, and recommended_action.
    """
    # Import official Google GenAI SDK
    try:
        from google import genai
        from google.genai import types
    except ImportError:
        print("[!] Dependency Error: 'google-genai' package is not installed.")
        print("    Please run: pip install -r requirements.txt")
        sys.exit(1)

    # Initialize the AI Client
    try:
        client = genai.Client(api_key=api_key)
    except Exception as e:
        print(f"[!] AI Client Error: Failed to initialize AI client: {e}")
        sys.exit(1)

    # Construct the cybersecurity analysis prompt
    prompt = f"""
You are a cybersecurity log analysis AI. Analyze the following log records:

--- LOG DATA START ---
{log_content}
--- LOG DATA END ---

Your Task:
1. Examine all login attempts, timestamps, user accounts, and IP addresses.
2. Identify repeated failures, rapid attempts, brute-force patterns, or normal user behavior.
3. Classify the overall security status as either "NORMAL" or "SUSPICIOUS".
4. Assign an appropriate risk level ("LOW", "MEDIUM", or "HIGH").
5. Provide a clear reason and a safe recommended action for the system administrator.

Return your response ONLY as a single valid JSON object in the following format:
{{
    "status": "NORMAL" or "SUSPICIOUS",
    "threat_type": "Name of threat (e.g., 'Possible Brute Force Attack' or 'None')",
    "risk_level": "LOW" or "MEDIUM" or "HIGH",
    "reason": "Concise explanation of the findings.",
    "recommended_action": "Safe, actionable recommendation for the administrator."
}}
"""

    # Query the AI model
    try:
        # response = client.models.generate_content(
        #     model="gemini-3.6-flash",
        #     contents=prompt,
        response = client.models.generate_content(
    model="gemini-3.1-flash-lite",
    contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.1
            )
        )
    except Exception as e:
        # Check for invalid API key or connection errors
        error_msg = str(e)
        if "API_KEY_INVALID" in error_msg or "400" in error_msg or "403" in error_msg:
            print("[!] API Error: Invalid or unauthorized Gemini API key.")
            print("    Please verify your GEMINI_API_KEY in the .env file.")
        else:
            print(f"[!] AI Connection Error: Failed to communicate with AI model: {e}")
        sys.exit(1)

    # Parse the AI response into a Python dictionary
    raw_text = response.text.strip() if response.text else ""
    
    # Clean possible markdown wrapping (e.g., ```json ... ```)
    if raw_text.startswith("```"):
        lines = raw_text.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        raw_text = "\n".join(lines).strip()

    try:
        analysis_result = json.loads(raw_text)
    except json.JSONDecodeError:
        print("[!] Parsing Error: Could not parse AI response as JSON.")
        print(f"    Raw AI output: {raw_text}")
        sys.exit(1)

    # Ensure required fields are present with fallback defaults
    return {
        "status": analysis_result.get("status", "UNKNOWN"),
        "threat_type": analysis_result.get("threat_type", "Unknown"),
        "risk_level": analysis_result.get("risk_level", "UNKNOWN"),
        "reason": analysis_result.get("reason", "No reason provided."),
        "recommended_action": analysis_result.get("recommended_action", "No action specified.")
    }


# ============================================================
# 3. ACTION STAGE
# The agent performs an action based on its decision by displaying
# a formatted security report and alert to the user.
# ============================================================
def display_result(analysis: dict) -> None:
    """
    ACTION: Formats and prints the security analysis and alert
    in the terminal.
    """
    status = analysis.get("status", "UNKNOWN").upper()
    threat_type = analysis.get("threat_type", "None")
    risk_level = analysis.get("risk_level", "LOW").upper()
    reason = analysis.get("reason", "")
    recommended_action = analysis.get("recommended_action", "")

    print("\n" + "=" * 50)
    print("               SECURITY ANALYSIS")
    print("=" * 50)
    print(f"Status             : {status}")
    print(f"Threat Type        : {threat_type}")
    print(f"Risk Level         : {risk_level}")
    print("-" * 50)
    print("Reason:")
    print(f"  {reason}")
    print("\nRecommended Action:")
    print(f"  {recommended_action}")
    print("=" * 50)

    # Display a clear high-visibility alert for suspicious activity
    if status == "SUSPICIOUS":
        print("\n[!] ALERT: Suspicious activity detected! Follow the recommended action above.\n")
    else:
        print("\n[✓] System normal. No immediate threat detected.\n")


# ============================================================
# MAIN AGENT ORCHESTRATOR
# ============================================================
def main():
    # Program header
    print("=" * 50)
    print("             AI LOG ANALYSIS AGENT")
    print("==================================================")
    print("Architecture: Perception -> Decision -> Action\n")

    # Verify API key configuration
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or api_key == "your_gemini_api_key_here":
        print("[!] Configuration Error: GEMINI_API_KEY is not set.")
        print("    1. Create a '.env' file based on '.env.example'")
        print("    2. Add your Gemini API key: GEMINI_API_KEY=your_key_here")
        print("    3. Get a free key at: https://aistudio.google.com/app/apikey")
        sys.exit(1)

    # 1. PERCEPTION: Read logs from the environment
    print("[+] [1/3] Perception: Reading 'logs.txt'...")
    log_content = read_logs("logs.txt")
    print(f"[+] Successfully loaded log data ({len(log_content.splitlines())} lines).")

    # 2. DECISION-MAKING: Ask AI to analyze the logs
    print("[+] [2/3] Decision-Making: Sending logs to AI model for evaluation...")
    analysis = analyze_logs(log_content, api_key)
    print("[+] AI analysis completed.")

    # 3. ACTION: Display the security result
    print("[+] [3/3] Action: Generating security alert and recommendations...")
    display_result(analysis)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Program interrupted by user. Exiting safely.")
        sys.exit(0)
