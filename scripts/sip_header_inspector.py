#!/usr/bin/env python3

"""
SIP Header Inspector
Purpose:
Analyze SIP call logs for indicators of caller ID spoofing.
This script does NOT generate or intercept calls.
"""

import re

def parse_sip_headers(log_text):
    headers = {}

    for line in log_text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()

    return headers


def spoofing_checks(headers):
    findings = []

    from_header = headers.get("From", "")
    via_header = headers.get("Via", "")
    contact_header = headers.get("Contact", "")

    # Basic checks
    if not from_header:
        findings.append("Missing From header")

    if "@" in from_header and "@" in contact_header:
        from_domain = from_header.split("@")[-1]
        contact_domain = contact_header.split("@")[-1]

        if from_domain != contact_domain:
            findings.append("From domain does not match Contact domain")

    if via_header.count("Via") > 2:
        findings.append("Unusual number of routing hops")

    return findings
def stir_shaken_check(headers):
    """
    Detects STIR/SHAKEN verification presence and attestation level
    """
    findings = []

    identity_header = headers.get("Identity")
    verstat = headers.get("Verstat")

    if not identity_header:
        findings.append("STIR/SHAKEN Identity header missing (HIGH RISK)")

    if verstat:
        if "TN-Validation-Passed" not in verstat:
            findings.append("STIR/SHAKEN verification failed")
    else:
        findings.append("STIR/SHAKEN verification status missing")

    return findings

def routing_analysis(headers):
    """
    Analyze SIP Via headers to identify suspicious call routing patterns
    """
    findings = []

    via_headers = []

    for key, value in headers.items():
        if key.lower().startswith("via"):
            via_headers.append(value)

    hop_count = len(via_headers)

    if hop_count > 2:
        findings.append(f"High number of routing hops detected ({hop_count})")

    suspicious_keywords = ["offshore", ".ru", ".cn", ".in", ".eu"]

    for hop in via_headers:
        for keyword in suspicious_keywords:
            if keyword in hop.lower():
                findings.append(f"Suspicious routing hop detected: {hop}")

    return findings

def analyze_log(file_path):
    with open(file_path, "r") as f:
        log_text = f.read()

    headers = parse_sip_headers(log_text)
    findings = spoofing_checks(headers)
    findings.extend(stir_shaken_check(headers))
    findings.extend(routing_analysis(headers))
    print("\n--- SIP Spoofing Analysis Report ---")
    for key, value in headers.items():
        print(f"{key}: {value}")

    if findings:
        print("\n⚠️ Potential Spoofing Indicators:")
        for item in findings:
            print(f"- {item}")
    else:
        print("\n✅ No obvious spoofing indicators detected")


if __name__ == "__main__":
    log_file = input("Enter SIP log file path: ")
    analyze_log(log_file)
