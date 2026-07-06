"""
Log Analyzer - a beginner cybersecurity project
=================================================

WHAT THIS DOES:
Real servers keep a "log file" - basically a running diary of every login
attempt. Every time someone tries to log in (successfully or not), a line
gets written to this file. This script reads that diary and looks for
suspicious patterns - specifically, an IP address that failed to log in
many times in a row. That pattern usually means someone is guessing
passwords over and over, which is called a "brute-force attack."

This uses the same basic building blocks the Google Cybersecurity course
teaches in its Python section: reading a file, looping over each line,
using regular expressions (regex) to pull out pieces of text, and storing
counts in a dictionary.

HOW TO RUN THIS:
    python log_analyzer.py

Make sure sample_login.log is in the same folder as this script.
"""

import re  # "re" is Python's built-in regular expressions library.
           # Regex lets us describe a PATTERN of text to search for,
           # instead of matching an exact string. We'll use it to pull
           # the username and IP address out of each log line.


# --- Step 1: Define what a "suspicious" number of failures looks like ---
# This is just a plain number we can easily change later.
FAILED_LOGIN_THRESHOLD = 3


def parse_log_line(line):
    """
    Takes ONE line of text from the log file, like:
        2026-07-06 14:23:01 LOGIN_FAILED user=admin ip=203.0.113.5

    and pulls out the pieces we care about: whether it succeeded or
    failed, the username, and the IP address.

    Returns a dictionary like:
        {"status": "LOGIN_FAILED", "user": "admin", "ip": "203.0.113.5"}

    Returns None if the line doesn't match the expected format (this way,
    if the log has a weird or broken line, our program doesn't crash).
    """

    # This regex pattern describes the SHAPE of a valid log line.
    # Breaking it down piece by piece:
    #   \d{4}-\d{2}-\d{2}   -> a date like 2026-07-06 (4 digits, dash, 2 digits, dash, 2 digits)
    #   \s                  -> a single space
    #   \d{2}:\d{2}:\d{2}   -> a time like 14:23:01
    #   (LOGIN_SUCCESS|LOGIN_FAILED) -> captures whichever of these two words appears
    #   user=(\S+)          -> captures whatever non-space text comes after "user="
    #   ip=(\S+)            -> captures whatever non-space text comes after "ip="
    #
    # The parentheses () mean "capture this part so I can use it later."
    pattern = r"\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2}\s(LOGIN_SUCCESS|LOGIN_FAILED)\suser=(\S+)\sip=(\S+)"

    match = re.search(pattern, line)

    if match is None:
        # The line didn't match our expected format - skip it safely.
        return None

    # match.group(1), (2), (3) refer to the three (...) capture groups above,
    # in the order they appear in the pattern.
    return {
        "status": match.group(1),
        "user": match.group(2),
        "ip": match.group(3),
    }


def analyze_log(filename):
    """
    Reads the whole log file and counts how many times each IP address
    had a FAILED login. Returns a dictionary that looks like:
        {"203.0.113.5": 4, "198.51.100.7": 5, ...}
    """

    # A dictionary is like a labeled filing cabinet: each IP address is a
    # label (the "key"), and the number of failed logins is what's filed
    # under that label (the "value"). It starts empty.
    failed_attempts_by_ip = {}

    # "with open(...) as file" opens the file, and automatically closes
    # it again when we're done - even if something goes wrong partway
    # through. This is the standard, safe way to read a file in Python.
    with open(filename, "r") as file:
        for line in file:  # loop over the file one line at a time
            parsed = parse_log_line(line)

            if parsed is None:
                continue  # skip lines we couldn't understand

            if parsed["status"] == "LOGIN_FAILED":
                ip = parsed["ip"]

                # .get(ip, 0) means: "look up this IP in the dictionary;
                # if it's not there yet, treat it as 0." This is a common
                # pattern for counting things without crashing on the
                # very first time you see a new IP.
                failed_attempts_by_ip[ip] = failed_attempts_by_ip.get(ip, 0) + 1

    return failed_attempts_by_ip


def print_report(failed_attempts_by_ip):
    """
    Takes the dictionary of {ip: failure_count} and prints a
    human-readable report, flagging any IP over our threshold.
    """
    print("=" * 50)
    print("LOG ANALYSIS REPORT")
    print("=" * 50)

    if not failed_attempts_by_ip:
        print("No failed login attempts found. Nothing suspicious.")
        return

    # .items() lets us loop over BOTH the key (ip) and the value (count)
    # from the dictionary at the same time.
    for ip, count in failed_attempts_by_ip.items():
        if count >= FAILED_LOGIN_THRESHOLD:
            print(f"[SUSPICIOUS] {ip} had {count} failed login attempts "
                  f"(threshold is {FAILED_LOGIN_THRESHOLD}) - possible brute-force attack")
        else:
            print(f"[ok]         {ip} had {count} failed login attempt(s)")

    print("=" * 50)


# This special check means: "only run the code below if this file is
# being run directly (not imported into another script)." It's a
# standard Python convention you'll see constantly.
if __name__ == "__main__":
    results = analyze_log("sample_login.log")
    print_report(results)
