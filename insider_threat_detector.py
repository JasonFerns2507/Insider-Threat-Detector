import csv
from datetime import datetime

# --- Configuration ---
LOG_FILE = "cloud_access_logs.csv"
NORMAL_IPS = {"192.168.1.10", "192.168.1.15", "10.0.5.20", "10.0.5.25"} # Use a set for faster lookups
SENSITIVE_RESOURCES = {"/data/confidential/q4_results.pdf"}
EXCESSIVE_DOWNLOAD_MB = 200
ABNORMAL_HOURS_START = 22 # 10 PM
ABNORMAL_HOURS_END = 6   # 6 AM
# --- End Configuration ---

def check_log_entry(log_entry):
    """Applies detection rules to a single log entry."""
    alerts = []
    timestamp_str = log_entry.get("Timestamp")
    user_id = log_entry.get("UserID")
    source_ip = log_entry.get("SourceIP")
    action = log_entry.get("Action")
    resource = log_entry.get("Resource")
    status = log_entry.get("Status")
    data_transfer_mb_str = log_entry.get("DataTransferMB")

    # --- Rule 1: Abnormal Login Time ---
    try:
        if timestamp_str:
            # Parse the timestamp string into a datetime object
            timestamp_dt = datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%SZ")
            log_hour = timestamp_dt.hour
            # Check if the hour is within the abnormal range (wraps around midnight)
            if log_hour >= ABNORMAL_HOURS_START or log_hour < ABNORMAL_HOURS_END:
                if action == "login":
                     alerts.append(f"ALERT: Abnormal Login Time - User {user_id} logged in at {log_hour}:00")
    except ValueError:
        alerts.append(f"WARNING: Could not parse timestamp '{timestamp_str}'")


    # --- Rule 2: Excessive Data Download ---
    try:
        if data_transfer_mb_str:
            data_transfer_mb = float(data_transfer_mb_str)
            if action == "file_download" and data_transfer_mb > EXCESSIVE_DOWNLOAD_MB:
                alerts.append(f"ALERT: Excessive Data Download - User {user_id} downloaded {data_transfer_mb}MB from {resource}")
    except ValueError:
         alerts.append(f"WARNING: Could not parse DataTransferMB '{data_transfer_mb_str}'")


    # --- Rule 3: Login from Unusual IP ---
    if action == "login" and source_ip not in NORMAL_IPS:
        alerts.append(f"ALERT: Login from Unusual IP - User {user_id} from {source_ip}")

    # --- Rule 5: Sensitive Resource Access ---
    # (Simplified: Just checks downloads for now)
    if action == "file_download" and resource in SENSITIVE_RESOURCES:
         alerts.append(f"ALERT: Sensitive Resource Access - User {user_id} downloaded {resource}")
         
    # Rule 4 (Frequent Failed Actions) is more complex and skipped for now

    return alerts

# --- Main Script Logic ---
print("--- Insider Threat Detector ---")
print(f"Reading logs from: {LOG_FILE}\n")

suspicious_entries_count = 0
line_number = 0

try:
    with open(LOG_FILE, 'r', newline='') as csvfile:
        # Use DictReader to read rows as dictionaries (column_name: value)
        reader = csv.DictReader(csvfile) 
        
        # Check if headers match what we expect
        expected_headers = {"Timestamp", "UserID", "SourceIP", "Action", "Resource", "Status", "DataTransferMB"}
        if not expected_headers.issubset(reader.fieldnames):
             print(f"ERROR: Log file headers don't match expected headers. Found: {reader.fieldnames}")
             exit()

        for row in reader:
            line_number += 1
            triggered_alerts = check_log_entry(row)
            if triggered_alerts:
                suspicious_entries_count += 1
                print(f"Suspicious Activity Found (Log Line {line_number+1}):") # +1 because header is line 1
                # Print the original log entry for context
                print(f"  Log Entry: {row}") 
                # Print all alerts triggered for this entry
                for alert in triggered_alerts:
                    print(f"  {alert}")
                print("-" * 30) # Separator

    if suspicious_entries_count == 0:
        print("No suspicious activities detected based on current rules.")
    else:
        print(f"\nDetection complete. Found {suspicious_entries_count} log entries with suspicious activity.")

except FileNotFoundError:
    print(f"ERROR: Log file not found at {LOG_FILE}")
except Exception as e:
    print(f"An unexpected error occurred: {e}")