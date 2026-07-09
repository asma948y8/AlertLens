from flask import Flask, render_template, request, redirect, send_file # type: ignore
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle # type: ignore
from reportlab.lib import colors # type: ignore
import os
import json

app = Flask(__name__)

HISTORY_FILE = "history.json"


def load_history():
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as file:
                return json.load(file)
        except json.JSONDecodeError:
            return []
    return []


history = load_history()


def save_history():
    with open(HISTORY_FILE, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4, ensure_ascii=False)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():

    text = ""

    file = request.files.get("logfile")

    if file and file.filename != "":
        text = file.read().decode("utf-8", errors="ignore").strip().lower()
    else:
        text = request.form.get("log", "").strip().lower()

    if not text:
        return render_template(
            "result.html",
            result={
                "id": 0,
                "threat": "No Input",
                "severity": "-",
                "risk": "-",
                "mitre": "-"
            }
        )

    threat = "Unknown Activity"
    severity = "Low"
    risk = "20%"
    mitre = "N/A"

    sql_keywords = [
        "select",
        "union",
        "drop",
        "insert",
        "update",
        "delete",
        "or 1=1"
    ]

    if any(word in text for word in sql_keywords):
        threat = "SQL Injection"
        severity = "Critical"
        risk = "98%"
        mitre = "T1190 - Exploit Public-Facing Application"

    elif any(word in text for word in [
        "<script>",
        "javascript:",
        "onerror=",
        "onload="
    ]):
        threat = "Cross-Site Scripting (XSS)"
        severity = "Medium"
        risk = "70%"
        mitre = "T1059 - Command and Scripting Interpreter"

    elif any(word in text for word in [
        "failed login",
        "authentication failed",
        "invalid password",
        "login failed"
    ]):
        threat = "Brute Force"
        severity = "High"
        risk = "85%"
        mitre = "T1110 - Brute Force"

    result = {
        "id": len(history) + 1,
        "threat": threat,
        "severity": severity,
        "risk": risk,
        "mitre": mitre
    }

    if threat != "Unknown Activity":
        history.append(result)
        save_history()

    return render_template("result.html", result=result)


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/history")
def show_history():
    return render_template(
        "history.html",
        history=history
    )


@app.route("/clear-history")
def clear_history():
    history.clear()
    save_history()
    return redirect("/history")


@app.route("/download-pdf")
def download_pdf():

    filename = "analysis_history.pdf"

    doc = SimpleDocTemplate(filename)

    data = [
        ["ID", "Threat", "Severity", "Risk", "MITRE"]
    ]

    for item in history:
        data.append([
            item["id"],
            item["threat"],
            item["severity"],
            item["risk"],
            item["mitre"]
        ])

    table = Table(data)

    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0284C7")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ALIGN", (0, 0), (-1, -1), "CENTER")
        ])
    )

    doc.build([table])

    return send_file(
        filename,
        as_attachment=True
    )


if __name__ == "__main__":
    app.run(debug=True)