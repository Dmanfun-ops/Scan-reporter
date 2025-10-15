#!/usr/bin/env python3
"""
scan_reporter.py

- Runs Nmap (XML output)
- Optionally triggers a Nessus scan via Nessus API (access_key + secret_key)
- Parses Nmap and Nessus XML results
- Produces an HTML report (Jinja2). Optionally a PDF via pdfkit/wkhtmltopdf.

Dependencies:
    pip install requests jinja2 lxml pdfkit

Notes:
    - Nessus API: export NESSUS_URL, NESSUS_ACCESS_KEY, NESSUS_SECRET_KEY
    - Nessus policy must exist in the Nessus server (or script will attempt to use default)
"""

import argparse
import subprocess
import tempfile
import os
import time
import json
import logging
from pathlib import Path
import xml.etree.ElementTree as ET
from jinja2 import Template
import requests

# Optional PDF export
try:
    import pdfkit
    PDFKIT_AVAILABLE = True
except Exception:
    PDFKIT_AVAILABLE = False

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


### -----------------------
### NMAP
### -----------------------
def run_nmap(targets, ports=None, args="-sV -O -T4", output_xml_path=None, sudo=False):
    """
    Run nmap with XML output.
    :param targets: string, comma separated or space separated
    :param ports: string like "1-65535" or "80,443"
    :param args: extra flags
    :param output_xml_path: where to save XML
    :param sudo: whether to run via sudo
    :return: path to xml file
    """
    if output_xml_path is None:
        tmp = tempfile.NamedTemporaryFile(suffix=".xml", delete=False)
        output_xml_path = tmp.name
        tmp.close()

    base_cmd = []
    if sudo:
        base_cmd.append("sudo")
    base_cmd.extend(["nmap", "-oX", output_xml_path])
    if ports:
        base_cmd.extend(["-p", ports])
    if args:
        base_cmd.extend(args.split())
    base_cmd.extend(targets.split(","))

    logging.info("Running nmap: %s", " ".join(base_cmd))
    proc = subprocess.run(base_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        logging.warning("Nmap returned non-zero code. stderr:\n%s", proc.stderr)
    return output_xml_path


def parse_nmap_xml(xml_path):
    """
    Parse nmap xml and return structured data.
    """
    ns = {}
    tree = ET.parse(xml_path)
    root = tree.getroot()
    hosts = []
    for h in root.findall("host"):
        host = {"addresses": [], "status": None, "ports": [], "os": [], "hostnames": []}
        st = h.find("status")
        if st is not None:
            host["status"] = st.attrib.get("state")
        for addr in h.findall("address"):
            host["addresses"].append(addr.attrib)
        hn = h.find("hostnames")
        if hn is not None:
            for name in hn.findall("hostname"):
                host["hostnames"].append(name.attrib)
        ports = h.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                portinfo = p.attrib.copy()
                state = p.find("state")
                if state is not None:
                    portinfo["state"] = state.attrib.get("state")
                service = p.find("service")
                if service is not None:
                    portinfo["service"] = service.attrib
                host["ports"].append(portinfo)
        osnode = h.find("os")
        if osnode is not None:
            for osmatch in osnode.findall("osmatch"):
                host["os"].append(osmatch.attrib)
        hosts.append(host)
    return {"nmap_file": str(xml_path), "hosts": hosts}


### -----------------------
### NESSUS (via API)
### -----------------------
class NessusAPI:
    def __init__(self, url, access_key, secret_key, verify=True):
        self.url = url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}"
        })
        self.verify = verify

    def _post(self, path, json=None, data=None):
        url = f"{self.url}{path}"
        r = self.session.post(url, json=json, data=data, verify=self.verify)
        r.raise_for_status()
        return r.json()

    def _get(self, path, params=None, stream=False):
        url = f"{self.url}{path}"
        r = self.session.get(url, params=params, verify=self.verify, stream=stream)
        r.raise_for_status()
        return r

    def list_policies(self):
        return self._get("/policies").json()

    def create_scan(self, name, targets, policy_id=None):
        payload = {"uuid": None, "settings": {"name": name, "text_targets": ",".join(targets)}}
        if policy_id:
            payload["settings"]["policy_id"] = policy_id
        # If no policy_id provided, Nessus may pick default; API requires uuid ordinarily for advanced use.
        # For typical Nessus Managed, using policy_id works.
        r = self._post("/scans", json=payload)
        return r

    def launch_scan(self, scan_id):
        r = self._post(f"/scans/{scan_id}/launch")
        return r

    def get_scan_status(self, scan_id):
        r = self._get(f"/scans/{scan_id}")
        return r.json()

    def download_scan(self, scan_id, format="nessus", dest_path=None):
        # format can be: nessus, csv, html, pdf (if allowed)
        r = self._get(f"/scans/{scan_id}/export")
        # Create export
        j = r.json()
        file_id = j.get("file")
        # If direct route required:
        if file_id is None:
            # Some Nessus API versions: request export then poll
            payload = {"format": format}
            r2 = self._post(f"/scans/{scan_id}/export", json=payload)
            token = r2.get("token")
            # Poll until ready
            while True:
                st = self._get(f"/scans/{scan_id}/export/{token}")
                j = st.json()
                if j.get("status") == "ready":
                    file_id = j.get("file")
                    break
                time.sleep(3)
        if dest_path is None:
            dest_path = tempfile.NamedTemporaryFile(suffix=f".{format}", delete=False).name
        dl = self._get(f"/scans/{scan_id}/export/{file_id}/download", stream=True)
        with open(dest_path, "wb") as f:
            for chunk in dl.iter_content(chunk_size=8192):
                f.write(chunk)
        return dest_path


def run_nessus_scan_and_get_report(api: NessusAPI, targets, scan_name="Automated Scan", policy_name=None, wait_for_finish=True, poll_interval=8):
    # Naive flow:
    logging.info("Attempting to create Nessus scan. Policy: %s", policy_name)
    policy_id = None
    if policy_name:
        try:
            pols = api._get("/policies").json()
            # policies endpoint structure may vary - attempt simple search
            for p in pols.get("policies", []):
                if p.get("name") == policy_name:
                    policy_id = p.get("id")
                    break
        except Exception as e:
            logging.warning("Couldn't enumerate policies: %s", e)

    try:
        creation = api.create_scan(scan_name, targets, policy_id)
        scan_id = creation.get("scan", {}).get("id") or creation.get("id")
    except Exception as e:
        logging.error("Failed to create Nessus scan: %s", e)
        return None

    if not scan_id:
        logging.error("Could not get scan id from creation response.")
        return None

    logging.info("Launching Nessus scan id: %s", scan_id)
    try:
        api.launch_scan(scan_id)
    except Exception as e:
        logging.warning("Launch endpoint may not be available or returned error: %s", e)

    if wait_for_finish:
        logging.info("Polling Nessus scan status...")
        while True:
            st = api.get_scan_status(scan_id)
            status = st.get("info", {}).get("status") or st.get("scan", {}).get("status")
            logging.info("Scan status: %s", status)
            if status and status.lower() in ("completed", "ready"):
                break
            time.sleep(poll_interval)

    # Export report in nessus (XML-based) format
    logging.info("Exporting Nessus report (nessus format)...")
    report_path = api.download_scan(scan_id, format="nessus")
    logging.info("Saved Nessus report to %s", report_path)
    return report_path


def parse_nessus_nessus_xml(path):
    """
    Parse a .nessus (XML) file. Return list of hosts with issues.
    The .nessus format is XML; we will extract plugin results per host.
    """
    ns = {}
    tree = ET.parse(path)
    root = tree.getroot()
    # structure: ./Report/ReportHost/ReportItem
    report = {"file": str(path), "hosts": []}
    for rh in root.findall(".//ReportHost"):
        host = {"name": rh.attrib.get("name"), "items": []}
        for item in rh.findall("ReportItem"):
            entry = item.attrib.copy()
            # text fields may be child elements
            for child in item:
                if child.text:
                    entry[child.tag] = (child.text or "").strip()
            host["items"].append(entry)
        report["hosts"].append(host)
    return report


### -----------------------
### REPORTING (Jinja2 HTML)
### -----------------------
REPORT_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Scan Report - {{ title }}</title>
<style>
body { font-family: Arial, sans-serif; margin: 20px; color: #111; }
h1,h2,h3 { color: #0b3d91; }
table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }
th, td { border: 1px solid #ddd; padding: 6px 8px; text-align: left; }
th { background: #f2f4f7; }
.port-open { color: green; font-weight: bold; }
.port-closed { color: grey; }
.vuln-high { color: #a70000; font-weight: bold; }
.vuln-medium { color: #e65b00; }
.vuln-low { color: #b08b00; }
.small { font-size: 0.9em; color: #555; }
.header { display:flex; justify-content:space-between; align-items:center; }
.meta { font-size:0.9em; color:#555; }
</style>
</head>
<body>
<div class="header">
  <div>
    <h1>Scan Report</h1>
    <div class="small">{{ title }}</div>
  </div>
  <div class="meta">
    Generated: {{ generated }}<br/>
    Nmap file: {{ nmap.nmap_file if nmap }}<br/>
    Nessus file: {{ nessus.file if nessus }}
  </div>
</div>

{% if nmap %}
<h2>Nmap Results</h2>
{% for host in nmap.hosts %}
  <h3>Host: {{ host.addresses|map(attribute='addr')|join(', ') if host.addresses else "Unknown" }}</h3>
  <div>Status: <strong>{{ host.status }}</strong></div>
  {% if host.hostnames %}<div>Hostnames: {{ host.hostnames|join(', ') }}</div>{% endif %}
  {% if host.os %}<div>OS matches: {{ host.os|map(attribute='name')|join('; ') }}</div>{% endif %}
  {% if host.ports %}
    <table>
      <thead><tr><th>Port</th><th>Proto</th><th>State</th><th>Service</th></tr></thead>
      <tbody>
      {% for p in host.ports %}
        <tr>
          <
