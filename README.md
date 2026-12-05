# AI-Log-Correlation-
An AI agent correlating MFA, Endpoint and Azure logs 
# 🛡️ Cross-Log MITRE ATT&CK Detection Agent

An AI-assisted SOC triage and threat correlation agent that ingests **Azure Activity**, **Entra ID MFA**, and **Endpoint (Windows/Sysmon)** JSON logs to detect, reconstruct, and explain **10 cross-platform MITRE ATT&CK techniques**.

Built to run **100% in the cloud for free** (zero credit card or local GPU required) using **Google Colab**, **Pandas**, **Gradio**, and **Google Gemini 3.5 Flash-Lite**.

---

## 🏗️ Architecture & Privacy Pipeline

```text
[ User Uploads 3 JSON Log Files ]
               │
               ▼
┌──────────────────────────────┐
│ 1. Deterministic Pre-Filter  │  ──► Drops benign noise locally via Pandas
│    (10 MITRE ATT&CK Rules)   │      & caps events to protect free API limits
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ 2. Local PII Anonymizer      │  ──► Masks emails (USER_1), IPs (IP_1), & GUIDs
│    (Client-Side Scrubbing)   │      before any data leaves the notebook
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ 3. Gemini 3.5 Flash-Lite     │  ──► Correlates timelines across MFA, Azure,
│    (AI SOC Reasoning)        │      & Endpoint logs + maps MITRE IDs
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ 4. Local Deanonymization     │  ──► Restores real usernames/IPs in browser
│    & Gradio Forensic Report  │      and renders Markdown containment plan
└──────────────────────────────┘
```

### Key Features
* **Zero-Cost Cloud Execution:** Runs completely inside Google Colab using Google AI Studio's free-tier Gemini API (`gemini-3.5-flash-lite`).
* **Token-Saving Deterministic Pre-Filtering:** Filters out benign baseline traffic locally in Python/Pandas before invoking the LLM, reducing API token usage by >90%.
* **Client-Side Privacy Protection:** Automatically replaces email addresses, IPv4 addresses, and Azure tenant/subscription GUIDs with deterministic aliases (`USER_1`, `IP_1`, `[REDACTED_GUID]`) prior to external API calls, restoring them locally in the final report.
* **Interactive Web Dashboard:** Provides a drag-and-drop 3-file upload interface powered by Gradio.

---

## 🎯 Supported MITRE ATT&CK Detections (10 Rules)

| # | MITRE Technique | ID | Cross-Log Correlation Logic |
| :--- | :--- | :--- | :--- |
| **1** | **MFA Fatigue / Push Bombing** | `T1621` | `>=3` MFA push failures followed by a successful MFA approval and Azure sign-in. |
| **2** | **Valid Accounts (Impossible Travel)** | `T1078` | Successful MFA authentications from multiple distinct countries within a short window. |
| **3** | **Account Manipulation** | `T1098` | Privileged role/group assignment in Entra ID (`Add member to role`) paired with local group changes. |
| **4** | **Impair Defenses** | `T1562` | Conditional Access policy deletion/modification paired with Defender real-time monitoring disabled. |
| **5** | **Command & Scripting: PowerShell** | `T1059.001` | Azure Cloud Shell activity paired with obfuscated/encoded PowerShell (`-enc`, `IEX`, `DownloadString`). |
| **6** | **Indicator Removal: Clear Logs** | `T1070.001` | Deletion of Azure diagnostic audit settings paired with Windows Event ID `1102` or `wevtutil cl`. |
| **7** | **Create Account** | `T1136` | Backdoor user creation in Entra ID (`Create user`) and local endpoint (`Event ID 4720` / `net user /add`). |
| **8** | **Brute Force / Password Spray** | `T1110` | Single source IP triggering failed logins across `>=3` distinct corporate user accounts. |
| **9** | **Remote Services (RDP/SSH)** | `T1021` | Azure NSG rule opened for port `3389`/`22` paired with `RemoteInteractive` (`LogonType 10`) endpoint logon. |
| **10** | **Data Staging & Exfiltration** | `T1074` / `T1567` | Azure Storage Account `listKeys`/SAS generation paired with `azcopy`, `rclone`, or archive staging. |

---

## 🚀 Quickstart Guide (Google Colab)

### 1. Generate a Free Gemini API Key
1. Visit [Google AI Studio](https://google.com) and sign in with a Google account.
2. Click **Create API key** → **Create API key in new project** and copy the key (`AIza...`).

### 2. Configure Google Colab Secrets
1. Open [Google Colab](https://google.com) and create a **New Notebook**.
2. Click the **Key icon (Secrets)** in the left sidebar.
3. Add a new secret named `GEMINI_API_KEY` with your copied API key as the value.
4. Toggle **Notebook access** to **ON**.

### 3. Run the Agent
1. Paste **Cell 1** (Dependencies & API Client), **Cell 2** (Pandas 10-Rule Pre-Filter & PII Anonymizer), and **Cell 3** (Gemini Analysis & Gradio UI) into your notebook.
2. Run each cell in order (`Shift + Enter`).
3. Click the generated Gradio interface or public `*.gradio.live` link.
4. Upload your three JSON log files (`azure_logs.json`, `mfa_logs.json`, `endpoint_logs.json`) and click **Submit**.

---

## 📂 Input JSON Schema

Each uploaded JSON file must contain an array of log objects sharing a common `user` identifier:

* **`mfa_logs.json`**:
  ```json
  [
    {
      "timestamp": "2026-12-05T08:00:00Z",
      "user": "alice@corp.com",
      "ip": "185.220.101.4",
      "country": "Russia",
      "status": "Failure",
      "method": "Push"
    }
  ]
  ```
* **`azure_logs.json`**:
  ```json
  [
    {
      "timestamp": "2026-12-05T08:02:00Z",
      "user": "alice@corp.com",
      "ip": "185.220.101.4",
      "operation": "Add member to role: Global Administrator",
      "status": "Success"
    }
  ]
  ```
* **`endpoint_logs.json`**:
  ```json
  [
    {
      "timestamp": "2026-12-05T08:04:00Z",
      "user": "alice@corp.com",
      "host": "WIN-FIN-01",
      "event_id": 4688,
      "process": "powershell.exe",
      "cmd": "powershell.exe -nop -w hidden -enc ..."
    }
  ]
  ```

---

## 🔒 Security & Cleanup Notes
* **Free-Tier Data Handling:** Never upload unredacted production logs on free-tier APIs. Always rely on the built-in `anonymize_and_restore()` scrubber or test with synthetic datasets.
* **Session Cleanup:** When finished in Google Colab, select **Runtime → Disconnect and delete runtime** to immediately wipe temporary uploaded files from the cloud container.

