!pip install -q -U gradio google-genai pandas

import json
import re
import pandas as pd
import gradio as gr
from google.colab import userdata
from google import genai
from google.genai import types

api_key = userdata.get("GEMINI_API_KEY")
if not api_key:
    raise ValueError("GEMINI_API_KEY not found in Colab Secrets! Click the Key icon on the left sidebar.")

client = genai.Client(api_key=api_key)
print("Step 1 Complete: Libraries installed and Gemini API Key loaded!")
def prefilter_suspicious_logs(azure_df, mfa_df, endpoint_df):
    flagged_users = {}

    def flag_user(user, rule_hint):
        if pd.isna(user) or not str(user).strip():
            return
        flagged_users.setdefault(str(user).strip(), set()).add(rule_hint)

    for df, cols in [
        (azure_df, ['timestamp', 'user', 'ip', 'operation', 'status']),
        (mfa_df, ['timestamp', 'user', 'ip', 'status', 'country']),
        (endpoint_df, ['timestamp', 'user', 'host', 'event_id', 'process', 'cmd'])
    ]:
        for c in cols:
            if c not in df.columns:
                df[c] = ""
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')

    # Rule 1: T1621 - MFA Fatigue
    mfa_fails = mfa_df[mfa_df['status'].astype(str).str.lower() == 'failure'].groupby('user').size()
    mfa_succ = set(mfa_df[mfa_df['status'].astype(str).str.lower() == 'success']['user'])
    for u in mfa_fails[mfa_fails >= 3].index:
        if u in mfa_succ:
            flag_user(u, "T1621 (MFA Fatigue / Push Bombing)")

    # Rule 2: T1078 - Impossible Travel
    valid_countries = mfa_df[mfa_df['country'].astype(str).str.strip() != ""]
    if not valid_countries.empty:
        multi_country = valid_countries.groupby('user')['country'].nunique()
        for u in multi_country[multi_country > 1].index:
            flag_user(u, "T1078 (Valid Accounts / Impossible Travel)")

    # Rule 3: T1098 - Account Manipulation
    role_ops = azure_df[azure_df['operation'].astype(str).str.contains('role|admin|privilege|group', case=False, na=False)]
    for u in role_ops['user'].unique():
        flag_user(u, "T1098 (Account Manipulation)")

    # Rule 4: T1562 - Impair Defenses
    ca_disable = azure_df[azure_df['operation'].astype(str).str.contains('conditional access|policy|delete|disable', case=False, na=False)]
    av_stop = endpoint_df[endpoint_df['cmd'].astype(str).str.contains('Set-MpPreference|DisableRealtimeMonitoring|sc stop|WinDefend', case=False, na=False)]
    for u in set(ca_disable['user']).union(set(av_stop['user'])):
        flag_user(u, "T1562 (Impair Defenses)")

    # Rule 5: T1059.001 - PowerShell Execution
    ps_exec = endpoint_df[endpoint_df['cmd'].astype(str).str.contains('powershell.*-enc|Invoke-Expression|IEX|DownloadString', case=False, na=False)]
    for u in ps_exec['user'].unique():
        flag_user(u, "T1059.001 (Command & Scripting: PowerShell)")

    # Rule 6: T1070.001 - Clear Security Logs
    log_clear = endpoint_df[
        (endpoint_df['event_id'].astype(str) == '1102') |
        (endpoint_df['cmd'].astype(str).str.contains('wevtutil|Clear-EventLog', case=False, na=False))
    ]
    az_log_del = azure_df[azure_df['operation'].astype(str).str.contains('diagnostic|audit|log.*delete', case=False, na=False)]
    for u in set(log_clear['user']).union(set(az_log_del['user'])):
        flag_user(u, "T1070.001 (Indicator Removal: Clear Logs)")

    # Rule 7: T1136 - Create Account
    az_create = azure_df[azure_df['operation'].astype(str).str.contains('Create user|New-AzureADUser', case=False, na=False)]
    ep_create = endpoint_df[
        (endpoint_df['event_id'].astype(str) == '4720') |
        (endpoint_df['cmd'].astype(str).str.contains('net user.*\\/add|New-LocalUser', case=False, na=False))
    ]
    for u in set(az_create['user']).union(set(ep_create['user'])):
        flag_user(u, "T1136 (Create Account)")

    # Rule 8: T1110 - Brute Force / Password Spray
    failed_mfa_rows = mfa_df[mfa_df['status'].astype(str).str.lower() == 'failure']
    if not failed_mfa_rows.empty:
        spray_ips = failed_mfa_rows.groupby('ip')['user'].nunique()
        bad_ips = spray_ips[spray_ips >= 3].index
        targeted_users = mfa_df[mfa_df['ip'].isin(bad_ips)]['user'].unique()
        for u in targeted_users:
            flag_user(u, "T1110 (Brute Force / Password Spray)")

    # Rule 9: T1021 - Remote Services (RDP/SSH)
    nsg_open = azure_df[azure_df['operation'].astype(str).str.contains('security rule|NSG|3389|22', case=False, na=False)]
    rdp_ep = endpoint_df[endpoint_df['cmd'].astype(str).str.contains('mstsc|ssh|LogonType.*10|RemoteInteractive', case=False, na=False)]
    for u in set(nsg_open['user']).union(set(rdp_ep['user'])):
        flag_user(u, "T1021 (Remote Services: RDP/SSH)")

    # Rule 10: T1074 / T1567 - Data Staging & Exfiltration
    blob_key = azure_df[azure_df['operation'].astype(str).str.contains('listKeys|storage|blob|SAS', case=False, na=False)]
    exfil_tool = endpoint_df[endpoint_df['cmd'].astype(str).str.contains('azcopy|rclone|curl.*-T|Compress-Archive', case=False, na=False)]
    for u in set(blob_key['user']).union(set(exfil_tool['user'])):
        flag_user(u, "T1074 / T1567 (Data Staging & Exfiltration)")

    correlated_incidents = {}
    for user, hints in flagged_users.items():
        u_mfa = mfa_df[mfa_df['user'] == user].tail(15).copy()
        u_az = azure_df[azure_df['user'] == user].tail(15).copy()
        u_ep = endpoint_df[endpoint_df['user'] == user].tail(15).copy()

        for sub in [u_mfa, u_az, u_ep]:
            sub['timestamp'] = sub['timestamp'].astype(str)
            if 'cmd' in sub.columns:
                sub['cmd'] = sub['cmd'].astype(str).str.slice(0, 200)

        correlated_incidents[user] = {
            "candidate_mitre_rules_triggered": sorted(list(hints)),
            "mfa_events": u_mfa.to_dict(orient="records"),
            "azure_events": u_az.to_dict(orient="records"),
            "endpoint_events": u_ep.to_dict(orient="records")
        }

    return correlated_incidents


def anonymize_and_restore(data_dict):
    mapping, rev = {}, {}
    counts = {"USER": 1, "IP": 1}
    raw = json.dumps(data_dict)

    def sub_fn(prefix):
        def repl(m):
            val = m.group(0)
            if val not in mapping:
                alias = f"{prefix}_{counts[prefix]}"
                counts[prefix] += 1
                mapping[val], rev[alias] = alias, val
            return mapping[val]
        return repl

    scrubbed = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', sub_fn("USER"), raw)
    scrubbed = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', sub_fn("IP"), scrubbed)
    scrubbed = re.sub(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b', "[REDACTED_GUID]", scrubbed)
    return scrubbed, rev

print("Step 2 Complete: Pre-filter and Privacy Anonymizer ready!")

def analyze_logs(azure_file, mfa_file, endpoint_file):
    if not (azure_file and mfa_file and endpoint_file):
        return "Missing Files: Please upload all 3 JSON log files before clicking Submit."

    try:
        azure_df = pd.read_json(azure_file.name)
        mfa_df = pd.read_json(mfa_file.name)
        endpoint_df = pd.read_json(endpoint_file.name)
    except Exception as e:
        return f"JSON Format Error: Could not read one of your files. Details: {str(e)}"

    total_rows = len(azure_df) + len(mfa_df) + len(endpoint_df)
    filtered_incidents = prefilter_suspicious_logs(azure_df, mfa_df, endpoint_df)

    if not filtered_incidents:
        return f"Scan Complete: Analyzed {total_rows} total events. No suspicious MITRE patterns were triggered."

    safe_payload, reverse_map = anonymize_and_restore(filtered_incidents)

    try:
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=safe_payload,
            config=types.GenerateContentConfig(
                system_instruction=(
                    "You are a Tier-3 SOC Analyst. Analyze the pre-filtered correlated incidents across MFA, Azure, and Endpoint logs. "
                    "For each compromised user:\n"
                    "1. State the confirmed MITRE ATT&CK Technique ID(s) and Name(s).\n"
                    "2. Assign a Severity rating (CRITICAL, HIGH, or MEDIUM).\n"
                    "3. Write a concise chronological timeline connecting the MFA, Azure, and Endpoint events.\n"
                    "4. List 2-3 immediate containment actions.\n"
                    "Format the output cleanly in Markdown."
                ),
                temperature=0.2
            )
        )
        report = response.text
    except Exception as e:
        return f"Gemini API Error: {str(e)}"

    for alias, real_val in reverse_map.items():
        report = report.replace(alias, real_val)

    summary_banner = (
        "### Pre-Filter & Privacy Summary\n"
        f"- Raw Log Events Scanned: {total_rows}\n"
        f"- Suspicious User Timelines Isolated: {len(filtered_incidents)}\n"
        f"- Privacy Status: {len(reverse_map)} PII entities anonymized before cloud analysis & restored locally.\n\n"
    )
    return summary_banner + report


ui = gr.Interface(
    fn=analyze_logs,
    inputs=[
        gr.File(label="1. Upload azure_logs.json", file_types=[".json"]),
        gr.File(label="2. Upload mfa_logs.json", file_types=[".json"]),
        gr.File(label="3. Upload endpoint_logs.json", file_types=[".json"]),
    ],
    outputs=gr.Markdown(label="MITRE ATT&CK Forensic Report"),
    title="Cross-Log MITRE ATT&CK Detection Agent",
    description="Upload your Azure, MFA, and Endpoint JSON logs. Pandas pre-filters 10 MITRE attack patterns and scrubs PII locally before Gemini correlates the attack chain."
)

ui.launch(share=True, debug=False)
