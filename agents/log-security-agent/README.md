# AI Log Analysis Agent 🛡️

A simple, educational, and beginner-friendly **AI Agent** built with Python that inspects system activity logs, identifies potential cybersecurity threats using an AI model, and produces actionable security alerts in the terminal.

---

## 📌 Project Description

Modern cybersecurity systems must constantly monitor computer activity to detect unauthorized access or malicious behavior. This project demonstrates how an **AI Agent** can act as an automated security assistant. 

Instead of relying solely on rigid, hardcoded rules, this agent uses an AI language model to understand patterns across log records, classify system activity as **NORMAL** or **SUSPICIOUS**, determine risk levels, and recommend safe actions to the system administrator.

---

## 🎯 Project Objective

The goal of this project is to build a working, practical demonstration of the fundamental **AI Agent Cycle**:
1. **Perception**: Sensing and gathering data from the environment.
2. **Decision-Making**: Reasoning over the gathered data using an AI model.
3. **Action**: Executing an outcome based on the decision.

---

## 🤖 AI Agent Architecture

The project strictly follows the 3-stage agent lifecycle:

```
+------------------+
|   logs.txt       |  <-- Environment (Simulated Log File)
+------------------+
         |
         v
+------------------+
|   PERCEPTION     |  <-- Python reads & validates log entries
+------------------+
         |
         v
+------------------+
| DECISION-MAKING  |  <-- AI Model analyzes patterns, threat & risk
+------------------+
         |
         v
+------------------+
|     ACTION       |  <-- Terminal displays alerts & recommendations
+------------------+
```

### 1. Perception (Sensing)
The agent observes its environment by reading records from `logs.txt`. It verifies that the file exists and contains valid log entries.

### 2. Decision-Making (Reasoning)
The agent passes the log contents to the AI model (Google Gemini via the official `google-genai` SDK). The AI model evaluates:
* Repeated failed login attempts.
* Timestamps and rapid request frequencies.
* User account targets and source IP addresses.
* Potential brute-force or unauthorized access patterns.

The AI returns a structured decision containing:
* **Status**: `NORMAL` or `SUSPICIOUS`
* **Threat Type**: (e.g., *Possible Brute Force Attack*)
* **Risk Level**: `LOW`, `MEDIUM`, or `HIGH`
* **Reason**: Explanation of the detected pattern
* **Recommended Action**: Safe operational advice

### 3. Action (Executing)
The agent takes action by presenting a clear, formatted security report and high-visibility alert directly in the terminal for the security administrator.

---

## 🛠️ Technologies Used

* **Python 3.11+**: Core programming language.
* **Google GenAI Python SDK (`google-genai`)**: Official SDK for interacting with Google Gemini models.
* **python-dotenv**: Securely loads environment variables from a `.env` file.
* **VS Code / Windows Terminal**: Development and execution environment.

---

## 📁 Project Structure

```
AI_Log_Analysis_Agent/
│
├── agent.py            # Main agent program (Perception -> Decision -> Action)
├── logs.txt            # System log file containing simulated activity
├── requirements.txt    # Minimal required Python dependencies
├── .env.example        # Template for API key configuration
├── .gitignore          # Excludes secrets (.env) and virtual environments (venv/)
└── README.md           # Project documentation and guide
```

---

## 🚀 Installation and Setup (Windows)

Follow these simple steps in VS Code or PowerShell:

### Step 1: Open the Project in VS Code
Open VS Code and navigate to the project directory:
```powershell
cd "c:\Users\Yash\Desktop\AI Agent"
```

### Step 2: Create a Virtual Environment
Create an isolated Python virtual environment named `venv`:
```powershell
python -m venv venv
```

### Step 3: Activate the Virtual Environment
Activate the virtual environment:
```powershell
.\venv\Scripts\activate
```
*(You will see `(venv)` appear at the beginning of your terminal prompt).*

### Step 4: Install Dependencies
Install the required packages:
```powershell
pip install -r requirements.txt
```

### Step 5: Configure Your API Key
1. Create a copy of `.env.example` and name it `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Open `.env` and paste your Gemini API key:
   ```ini
   GEMINI_API_KEY=your_actual_api_key_here
   ```
   > 💡 **Tip:** You can generate a free Gemini API key in seconds at [Google AI Studio](https://aistudio.google.com/app/apikey).

### Step 6: Run the Agent
Run the agent script:
```powershell
python agent.py
```

---

## 🧪 Testing Scenarios

### Scenario 1: Suspicious Activity (Default)

Replace the contents of `logs.txt` with:
```text
10:01:12 Login failed - User: admin - IP: 192.168.1.20
10:01:15 Login failed - User: admin - IP: 192.168.1.20
10:01:18 Login failed - User: admin - IP: 192.168.1.20
10:01:21 Login failed - User: admin - IP: 192.168.1.20
10:01:24 Login successful - User: admin - IP: 192.168.1.20
```

**Expected Terminal Output:**
```
==================================================
             AI LOG ANALYSIS AGENT
==================================================
Architecture: Perception -> Decision -> Action

[+] [1/3] Perception: Reading 'logs.txt'...
[+] Successfully loaded log data (5 lines).
[+] [2/3] Decision-Making: Sending logs to AI model for evaluation...
[+] AI analysis completed.
[+] [3/3] Action: Generating security alert and recommendations...

==================================================
               SECURITY ANALYSIS
==================================================
Status             : SUSPICIOUS
Threat Type        : Possible Brute Force Attack
Risk Level         : HIGH
--------------------------------------------------
Reason:
  Multiple consecutive failed login attempts for user 'admin' from IP 192.168.1.20 within seconds, followed immediately by a successful login.

Recommended Action:
  Temporarily restrict or monitor IP 192.168.1.20, force a password reset for the admin account, and review multi-factor authentication (MFA) settings.
==================================================

[!] ALERT: Suspicious activity detected! Follow the recommended action above.
```

---

### Scenario 2: Normal Activity

To test normal system activity, replace the contents of `logs.txt` with:
```text
10:10:01 Login successful - User: yash - IP: 192.168.1.15
10:20:15 File opened - User: yash - File: notes.txt
10:30:22 Logout successful - User: yash - IP: 192.168.1.15
```

Run `python agent.py` again.

**Expected Terminal Output:**
```
==================================================
               SECURITY ANALYSIS
==================================================
Status             : NORMAL
Threat Type        : None
Risk Level         : LOW
--------------------------------------------------
Reason:
  Standard user workflow showing a single successful login, legitimate file access, and a clean logout from a consistent IP address.

Recommended Action:
  No action required. Routine system activity.
==================================================

[✓] System normal. No immediate threat detected.
```

---

## 🔒 Security and Safety Limitations

* **Educational Prototype**: This agent is built for educational and demonstration purposes. It is not a replacement for a full production SIEM (Security Information and Event Management) system.
* **Fictional Data**: Always test using simulated or sanitized log files.
* **Safe Actions Only**: The agent does not execute destructive commands, alter firewalls, block networks, or modify system files automatically.

---

## 🔮 Future Improvements

* 📡 **Live Stream Monitoring**: Reading log events in real-time as they are written by the OS.
* 📊 **Web Dashboard**: Visualizing attack metrics, risk levels, and history graphs.
* 📧 **Automated Notifications**: Sending instant email or Slack alerts to system administrators when HIGH risk is detected.
* 🗄️ **Database Persistence**: Storing historical audit logs in SQLite or PostgreSQL for trend analysis.
