# Python-Based Insider Threat Detection System (Simulation)

### Objective
This project demonstrates a basic system for detecting potential insider threats by analyzing simulated cloud access logs. It utilizes Python to generate realistic log data and then applies a set of predefined rules to flag suspicious activities often associated with insider risks (e.g., unusual login times, large data exfiltration, access from unknown locations).

This project showcases skills in:
-   Python scripting for security automation
-   Log generation and simulation
-   Rule-based threat detection
-   Log analysis fundamentals
-   Alignment with security concepts (NIST/ISO standards inspiration)

---

### How It Works

1.  **Log Generation (`log_generator.py`):**
    * Creates a `cloud_access_logs.csv` file containing simulated user activity logs.
    * Log entries include fields like `Timestamp`, `UserID`, `SourceIP`, `Action`, `Resource`, `Status`, and `DataTransferMB`.
    * Intentionally injects anomalies representing potential insider threats (e.g., logins at odd hours, unusually large file downloads, access from unrecognized IP addresses).

2.  **Threat Detection (`insider_threat_detector.py`):**
    * Reads the generated `cloud_access_logs.csv` file line by line.
    * Applies a set of detection rules to each log entry.
    * Flags entries that match suspicious patterns and prints alerts.
    * Provides a summary count of each type of alert triggered.

---

### Detection Rules Implemented

The detector script currently flags the following activities:

1.  **Abnormal Login Time:** Logins occurring outside typical business hours (defined as 10 PM - 6 AM).
2.  **Excessive Data Download:** Single file downloads exceeding a predefined threshold (e.g., 200 MB).
3.  **Login from Unusual IP:** Logins originating from IP addresses not on a predefined list of 'normal' corporate IPs.
4.  **Sensitive Resource Access:** Downloads of files marked as highly sensitive (e.g., specific confidential reports).

*(Note: Rule for frequent failed actions was considered but not implemented in this version for simplicity).*

---

### How to Use

1.  **Prerequisites:**
    * Python 3 installed
    * `pip` (Python package installer)

2.  **Clone the repository (or download files):**
    ```bash
    git clone [https://github.com/your-username/Python-Insider-Threat-Detector.git](https://github.com/your-username/Python-Insider-Threat-Detector.git)
    cd Python-Insider-Threat-Detector
    ```

3.  **Set up a virtual environment (Recommended):**
    ```bash
    python3 -m venv venv
    source venv/bin/activate  # On Windows use `venv\Scripts\activate`
    ```

4.  **Install dependencies (if any - currently none beyond standard library):**
    *(If we added external libraries later, you'd add: `pip install -r requirements.txt`)*

5.  **Generate Logs:**
    ```bash
    python3 log_generator.py
    ```
    This will create the `cloud_access_logs.csv` file.

6.  **Run the Detector:**
    ```bash
    python3 insider_threat_detector.py
    ```
    The script will output any detected suspicious activities and a final summary.

---

### Future Improvements

-   Implement detection for **frequent failed actions** within a time window.
-   Add more sophisticated **user baselining** (e.g., track typical login times/locations per user).
-   Integrate with external **threat intelligence feeds** (e.g., lists of known malicious IPs).
-   Develop a more **visual dashboard** using libraries like `matplotlib` or `pandas` for better reporting.
-   Refine rules based on **NIST SP 800-53** or **ISO 27001 Annex A** controls more explicitly.

---
