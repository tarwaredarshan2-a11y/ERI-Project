# ERI Network Agent — Gemini Version

## What this demonstrates

This is a standalone Network Security Analysis Agent for the midsem review.

The important part is the Gemini decision loop:

**PERCEPTION → LLM DECISION → ACTION → OBSERVATION → REASSESSMENT → FINAL ASSESSMENT**

### Demo scenario

An internal host `192.168.1.24` repeatedly connects to external destination
`185.220.101.7` over TLS/443 every 60 seconds.

The data is synthetic. No real IP is contacted.

Gemini first sees the network evidence and decides to check IP reputation.

The local synthetic reputation tool returns a suspicious reputation.

Gemini receives that new observation and decides to run beaconing analysis.

The local tool finds highly regular periodic traffic.

Gemini then correlates both observations and produces a cautious assessment such as
**Possible C2 communication**.

Beaconing and reputation alone do not prove compromise.

## Setup

Open PowerShell inside this `network_agent` folder.

Install:

```powershell
py -m pip install --user --no-cache-dir -r requirements.txt
```

Put your Gemini API key in `.env`:

```env
GEMINI_API_KEY=YOUR_KEY_HERE
GEMINI_MODEL=gemini-2.5-flash
```

Test:

```powershell
py test_gemini.py
```

Run:

```powershell
py -m streamlit run app.py
```

Then open:

`http://localhost:8501`

## Important

Do not share your Gemini API key in screenshots, chat, GitHub, or the `.env.example` file.

## Viva answer

"My module is the Network Security Analysis Agent. Gemini is used as the decision-maker inside an investigation loop. It receives the current network evidence, chooses the next investigation action, the selected safe local tool produces an observation, and that observation is sent back to Gemini for reassessment. Therefore Gemini is not only generating the final report; it is participating in the investigation decision process."
