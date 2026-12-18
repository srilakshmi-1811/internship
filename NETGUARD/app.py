
import os
import csv
import json
import shutil
import subprocess
import ipaddress
import xml.etree.ElementTree as ET

from datetime import datetime
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify,
    send_file
)


# ==========================================
# NETGUARD - FLASK CONFIGURATION
# ==========================================

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "netguard-local-development-key"
)

app.config["SESSION_COOKIE_NAME"] = "netguard_session"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_PATH"] = "/"
app.config["SESSION_PERMANENT"] = False

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")

os.makedirs(REPORT_DIR, exist_ok=True)

CSV_FILE = os.path.join(REPORT_DIR, "latest_scan.csv")
HISTORY_FILE = os.path.join(REPORT_DIR, "scan_history.json")

USERNAME = "admin"
PASSWORD = "netguard123"

NMAP_PATH = shutil.which("nmap")


# ==========================================
# LOGIN PROTECTION
# ==========================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("logged_in"):

            if request.path.startswith("/scan"):
                return jsonify({
                    "success": False,
                    "message": "Please login first."
                }), 401

            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# LOGIN ROUTE
# ==========================================

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        if username == USERNAME and password == PASSWORD:

            session.clear()
            session["logged_in"] = True
            session.permanent = False

            return redirect(url_for("dashboard"))

        return render_template(
            "index.html",
            error="Invalid username or password"
        )

    # Always show login page at home URL
    return render_template("index.html")


# ==========================================
# DASHBOARD ROUTE
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template("dashboard.html")


# ==========================================
# LOGOUT ROUTE
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    response = redirect(url_for("login"))

    response.delete_cookie(
        "netguard_session",
        path="/"
    )

    return response


# ==========================================
# HISTORY FUNCTIONS
# ==========================================

def load_history():

    if not os.path.exists(HISTORY_FILE):
        return []

    try:

        with open(
            HISTORY_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

            if isinstance(data, list):
                return data

    except (json.JSONDecodeError, OSError):
        pass

    return []


def save_history(history):

    with open(
        HISTORY_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            history,
            file,
            indent=4
        )


# ==========================================
# CSV REPORT
# ==========================================

def save_csv(results):

    fieldnames = [
        "Port",
        "Service",
        "Protocol",
        "Status",
        "Reason",
        "Scan Time",
        "Target IP"
    ]

    with open(
        CSV_FILE,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(results)


# ==========================================
# LOCALHOST VALIDATION
# ==========================================

def validate_target(target):

    target = target.strip().lower()

    if target == "localhost":
        return "127.0.0.1"

    try:

        ip = ipaddress.ip_address(target)

        if ip.is_loopback:
            return str(ip)

    except ValueError:
        pass

    return None


# ==========================================
# NMAP XML SCAN
# ==========================================

def perform_scan(target_ip):

    if not NMAP_PATH:

        raise RuntimeError(
            "Nmap was not found. Install Nmap and add it to PATH."
        )

    command = [
        NMAP_PATH,
        "-sT",
        "-Pn",
        "-n",
        "-p",
        "1-65535",
        "--reason",
        "-oX",
        "-",
        target_ip
    ]

    process = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=600
    )

    if process.returncode != 0:

        raise RuntimeError(
            process.stderr.strip() or "Nmap scan failed."
        )

    if not process.stdout.strip():

        raise RuntimeError(
            "Nmap returned empty XML output."
        )

    try:

        root = ET.fromstring(process.stdout)

    except ET.ParseError:

        raise RuntimeError(
            "Could not read Nmap XML output."
        )

    host = root.find(".//host")

    if host is None:

        raise RuntimeError(
            "No host information found in scan output."
        )

    ports_element = host.find("ports")

    if ports_element is None:

        raise RuntimeError(
            "No port information found in scan output."
        )

    scan_time = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    results = []

    counts = {
        "open": 0,
        "closed": 0,
        "filtered": 0,
        "other": 0
    }

    # Individual port results

    for port_element in ports_element.findall("port"):

        port_number = int(
            port_element.get("portid", 0)
        )

        protocol = port_element.get(
            "protocol", "tcp"
        ).upper()

        state_element = port_element.find("state")

        if state_element is None:

            state = "other"
            reason = "unknown"

        else:

            state = state_element.get(
                "state", "other"
            ).lower()

            reason = state_element.get(
                "reason", "unknown"
            )

        service_element = port_element.find("service")

        if service_element is not None:

            service = service_element.get(
                "name", "unknown"
            )

        else:

            service = "unknown"

        if state == "open":

            counts["open"] += 1

        elif state == "closed":

            counts["closed"] += 1

        elif state in ("filtered", "unfiltered"):

            counts["filtered"] += 1

        else:

            counts["other"] += 1

        results.append({

            "Port": port_number,
            "Service": service,
            "Protocol": protocol,
            "Status": state,
            "Reason": reason,
            "Scan Time": scan_time,
            "Target IP": target_ip

        })

    # Count grouped Nmap ports

    for extra_element in ports_element.findall("extraports"):

        extra_state = extra_element.get(
            "state", "other"
        ).lower()

        try:

            extra_count = int(
                extra_element.get("count", 0)
            )

        except (TypeError, ValueError):

            extra_count = 0

        if extra_state == "open":

            counts["open"] += extra_count

        elif extra_state == "closed":

            counts["closed"] += extra_count

        elif extra_state in ("filtered", "unfiltered"):

            counts["filtered"] += extra_count

        else:

            counts["other"] += extra_count

    total_ports = sum(counts.values())

    return {

        "success": True,
        "message": "Scan completed successfully.",
        "target": target_ip,
        "scan_time": scan_time,
        "total_ports": total_ports,
        "open_ports": counts["open"],
        "closed_ports": counts["closed"],
        "filtered_ports": counts["filtered"],
        "other_ports": counts["other"],
        "results": results

    }


# ==========================================
# SCAN ROUTE
# ==========================================

@app.route("/scan", methods=["POST"])
@login_required
def scan():

    data = request.get_json(silent=True) or {}

    target = data.get("target", "").strip()

    if not target:

        return jsonify({

            "success": False,
            "message": "Please enter a target IP address."

        }), 400

    target_ip = validate_target(target)

    if not target_ip:

        return jsonify({

            "success": False,
            "message": "Only localhost or 127.0.0.1 can be scanned."

        }), 403

    try:

        scan_data = perform_scan(target_ip)

        save_csv(scan_data["results"])

        history = load_history()

        history.insert(0, {

            "target": scan_data["target"],
            "scan_time": scan_data["scan_time"],
            "total_ports": scan_data["total_ports"],
            "open_ports": scan_data["open_ports"],
            "closed_ports": scan_data["closed_ports"],
            "filtered_ports": scan_data["filtered_ports"],
            "other_ports": scan_data["other_ports"]

        })

        history = history[:50]

        save_history(history)

        print("\n========== NETGUARD SCAN ==========")
        print("Target:", target_ip)
        print("Total:", scan_data["total_ports"])
        print("Open:", scan_data["open_ports"])
        print("Closed:", scan_data["closed_ports"])
        print("Filtered:", scan_data["filtered_ports"])
        print("Other:", scan_data["other_ports"])
        print("===================================\n")

        return jsonify(scan_data)

    except subprocess.TimeoutExpired:

        return jsonify({

            "success": False,
            "message": "Scan timed out. Please try again."

        }), 504

    except Exception as error:

        print("SCAN ERROR:", str(error))

        return jsonify({

            "success": False,
            "message": str(error)

        }), 500


# ==========================================
# SCAN HISTORY
# ==========================================

@app.route("/scan-history")
@login_required
def scan_history():

    return jsonify(load_history())


# ==========================================
# DOWNLOAD CSV REPORT
# ==========================================

@app.route("/download-report")
@login_required
def download_report():

    if not os.path.exists(CSV_FILE):

        return jsonify({

            "success": False,
            "message": "No scan report available."

        }), 404

    return send_file(

        CSV_FILE,
        as_attachment=True,
        download_name="netguard_scan_report.csv",
        mimetype="text/csv"

    )


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    print("===================================")
    print("       NETGUARD PORT SCANNER       ")
    print("===================================")

    print("Nmap:", NMAP_PATH)
    print("Open: http://127.0.0.1:5000")
    print("Login username:", USERNAME)
    print("Login password:", PASSWORD)

    print("===================================")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
