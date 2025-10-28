import csv
import datetime
import random
from datetime import timedelta

# Define the headers for our log file
HEADERS = ["Timestamp", "UserID", "SourceIP", "Action", "Resource", "Status", "DataTransferMB"]

# --- Simulation Parameters ---
NUM_LOG_ENTRIES = 100 # How many log lines to generate
USER_IDS = ["j.doe", "a.smith", "m.lee", "admin_user", "test_user"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.15", "10.0.5.20", "10.0.5.25"]
SUSPICIOUS_IP = "185.12.55.101" # An IP outside the normal range
ACTIONS = ["login", "file_download", "file_upload", "vm_create", "permission_change", "file_delete"]
RESOURCES = ["/data/report.docx", "/data/project_plan.xlsx", "/data/confidential/q4_results.pdf", 
             "/data/archive.zip", "vm-webserver-prod", "vm-db-dev", "user_permissions_db"]
# --- End Parameters ---

def generate_log_entry(current_time):
    """Generates a single log entry, with occasional suspicious activity."""
    user = random.choice(USER_IDS)
    action = random.choice(ACTIONS)
    resource = random.choice(RESOURCES)
    status = random.choices(["Success", "Failure"], weights=[90, 10], k=1)[0] # 90% success rate
    data_transfer = 0
    ip = random.choice(NORMAL_IPS)
    timestamp = current_time.strftime("%Y-%m-%dT%H:%M:%SZ")

    # --- Inject Suspicious Activity ---
    # 1. Occasional large download
    if action == "file_download" and random.random() < 0.05: # 5% chance 
        data_transfer = round(random.uniform(200, 1000), 1) # 200MB - 1GB
        resource = "/data/confidential/q4_results.pdf" # Make it a sensitive file
        print(f"[*] Injecting large download: {user} from {ip} downloading {data_transfer}MB")
    elif action == "file_download":
        data_transfer = round(random.uniform(0.1, 50), 1) # Normal small download

    # 2. Occasional login from suspicious IP
    if action == "login" and random.random() < 0.03: # 3% chance
        ip = SUSPICIOUS_IP
        print(f"[*] Injecting suspicious IP login: {user} from {ip}")

    # 3. Occasional login outside business hours (e.g., 1 AM - 5 AM)
    if action == "login" and current_time.hour >= 1 and current_time.hour <= 5 and random.random() < 0.1: # 10% chance if between 1-5 AM
       print(f"[*] Injecting outside hours login: {user} at {timestamp}")
       
    # 4. Occasional permission change attempt (higher failure rate)
    if action == "permission_change":
        status = random.choices(["Success", "Failure"], weights=[30, 70], k=1)[0] # More likely to fail
        print(f"[*] Injecting permission change: {user} attempting on {resource}, Status: {status}")

    return [timestamp, user, ip, action, resource, status, data_transfer]

# --- Main Script Logic ---
log_data = []
start_time = datetime.datetime.now(datetime.timezone.utc) - timedelta(days=1) # Start logs from yesterday

print(f"Generating {NUM_LOG_ENTRIES} log entries...")

for i in range(NUM_LOG_ENTRIES):
    # Increment time slightly for each entry
    current_time = start_time + timedelta(minutes=random.randint(1, 15)*i) 
    log_data.append(generate_log_entry(current_time))

# Write the data to a CSV file
output_filename = "cloud_access_logs.csv"
try:
    with open(output_filename, 'w', newline='') as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(HEADERS) # Write the header row
        writer.writerows(log_data) # Write all the log data
    print(f"\n[+] Successfully generated {len(log_data)} log entries.")
    print(f"[+] Log data saved to: {output_filename}")
except IOError as e:
    print(f"[!] ERROR: Could not write to file {output_filename}: {e}")