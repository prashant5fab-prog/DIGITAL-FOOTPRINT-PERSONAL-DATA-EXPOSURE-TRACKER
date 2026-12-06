#!/usr/bin/env python3

import hashlib
import hmac
import http.client
import os
import queue
import re
import secrets
import socket
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import quote, urlencode

try:
    import tkinter as tk
    from tkinter import messagebox, ttk
except ImportError:
    sys.exit("Tkinter is missing. Re-run the Python installer, choose 'Modify' and tick 'tcl/tk and IDLE'.")


# =============================================================================
# 1. SETTINGS
# =============================================================================
GITHUB_TOKEN = " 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 "       # optional: raises GitHub's limit from 60 to 5000 lookups per hour
YOUTUBE_API_KEY = "AIzaSyAbRBU9_DzcL0MbLgATw8mohos12kNqEQM"    # optional: free key from Google Cloud ("YouTube Data API v3"); without it YouTube = Unable to Check

APP_TITLE = "Digital Footprint & Personal Data Exposure Tracker"          # the name shown in the window
DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "digital_footprint.db")   # created automatically
USER_AGENT = "DigitalFootprintTracker/1.0 (student project)"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
FOUND, NOT_FOUND, UNABLE = "Found", "Not Found", "Unable to Check"      # the only 3 results a platform check can have


# =============================================================================
# 2. SMALL HELPERS
# =============================================================================
def now():
    """Current date and time as text, e.g. '2026-11-21 15:30:00'."""
    return datetime.now().strftime(DATE_FORMAT)


def nice_date(text):
    """'2026-11-21 15:30:00' -> '21 Nov 2026, 3:30 PM'."""
    try:
        moment = datetime.strptime(text, DATE_FORMAT)
    except ValueError:
        return text
    return moment.strftime("%d %b %Y, ") + moment.strftime("%I:%M %p").lstrip("0")


# ---- passwords: we never store the password itself, only a salted PBKDF2 hash ----
ITERATIONS = 600_000


def hash_password(password, salt=None):
    """Returns (hash, salt). A new random salt is made for every new user."""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS)
    return digest.hex(), salt


def password_matches(password, saved_hash, salt):
    """True if the typed password gives the same hash as the saved one."""
    digest, _ = hash_password(password, salt)
    return hmac.compare_digest(digest, saved_hash)


# ---- checking what the user typed ----
EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$")
ACCOUNT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,30}$")
SCAN_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,39}$")


def valid_email(text):
    return (len(text) <= 254 and ".." not in text and ".@" not in text and not text.startswith(".")
            and EMAIL_PATTERN.match(text) is not None)


def password_problem(password):
    """Returns a message if the password is too weak, otherwise None."""
    if len(password) < 8:
        return "Your password must be at least 8 characters long."
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Your password must contain at least one letter and one number."
    return None


def split_list(text):
    """'A; B; C' -> ['A', 'B', 'C']"""
    return [part.strip() for part in text.split(";") if part.strip()]


def pack_lines(rows):
    """List of rows -> one text. One line per row, fields separated by '|'  (used to save lists in SQLite)."""
    return "\n".join("|".join(str(field).replace("|", "/").replace("\n", " ") for field in row) for row in rows)


def unpack_lines(text, field_count):
    """Opposite of pack_lines: text -> list of rows, each with exactly field_count fields."""
    rows = []
    for line in text.split("\n"):
        if line.strip():
            fields = line.split("|")
            rows.append((fields + [""] * field_count)[:field_count])
    return rows


# =============================================================================
# 3. DATABASE  (SQLite file "digital_footprint.db", created on first start, never deleted)
# =============================================================================
# * Every SQL command uses "?" placeholders, so typed text can never run as SQL.
# * Every scan query contains "WHERE user_id = ?": a user can only see their OWN scans.
#   This is enforced here in the database code, not just by hiding things in the window.
def db_run(sql, params=(), want="nothing"):
    """Runs ONE SQL command. want = 'one' row, 'all' rows, 'count' of changed rows,
    or 'nothing' (then the id of a newly inserted row is returned)."""
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")          # makes SQLite enforce the FOREIGN KEY links
    try:
        cursor = connection.execute(sql, params)
        if want == "one":
            result = cursor.fetchone()
        elif want == "all":
            result = cursor.fetchall()
        elif want == "count":
            result = cursor.rowcount
        else:
            result = cursor.lastrowid
        connection.commit()
        return result
    finally:
        connection.close()


def create_tables():
    """Creates the three tables if they do not exist yet (safe to run on every start)."""
    db_run("""CREATE TABLE IF NOT EXISTS Users (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        full_name TEXT NOT NULL,
        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        created_at TEXT NOT NULL)""")
    db_run("""CREATE TABLE IF NOT EXISTS EmailScan (
        scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES Users(user_id) ON DELETE CASCADE,
        email TEXT NOT NULL,
        breach_count INTEGER NOT NULL,
        breach_details TEXT NOT NULL,
        exposed_data TEXT NOT NULL,
        exposure_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        count_points INTEGER NOT NULL,
        data_points INTEGER NOT NULL,
        password_points INTEGER NOT NULL,
        notes TEXT NOT NULL,
        scan_date TEXT NOT NULL)""")
    db_run("""CREATE TABLE IF NOT EXISTS UsernameScan (
        scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES Users(user_id) ON DELETE CASCADE,
        username TEXT NOT NULL,
        platforms_checked INTEGER NOT NULL,
        platforms_found INTEGER NOT NULL,
        profile_details TEXT NOT NULL,
        scan_date TEXT NOT NULL)""")


# ---- users ----
def add_user(full_name, username, email, password_hash, salt):
    """Saves a new user. Raises sqlite3.IntegrityError if the username already exists."""
    return db_run("INSERT INTO Users (full_name, username, email, password_hash, password_salt, created_at) "
                  "VALUES (?, ?, ?, ?, ?, ?)", (full_name, username, email, password_hash, salt, now()))


def find_user(username):
    return db_run("SELECT * FROM Users WHERE username = ?", (username,), "one")


# ---- scans (the same four functions work for both modules; each has its own table) ----
def check_table(table):
    """Table names cannot be '?' placeholders, so we only allow our two fixed names."""
    if table not in ("EmailScan", "UsernameScan"):
        raise ValueError("unknown table")
    return table


def list_scans(table, user_id):
    return db_run("SELECT * FROM %s WHERE user_id = ? ORDER BY scan_id DESC" % check_table(table), (user_id,), "all")


def get_scan(table, user_id, scan_id):
    """Returns the scan, or None if it does not exist OR belongs to another user."""
    return db_run("SELECT * FROM %s WHERE scan_id = ? AND user_id = ?" % check_table(table),
                  (scan_id, user_id), "one")


def delete_scan(table, user_id, scan_id):
    """Deletes one of the user's OWN scans. Returns how many rows were removed (0 or 1)."""
    return db_run("DELETE FROM %s WHERE scan_id = ? AND user_id = ?" % check_table(table),
                  (scan_id, user_id), "count")


def save_email_scan(user_id, email, breaches, exposed, score, notes):
    """breaches = list of dicts (see check_email), score = dict (see calculate_score)."""
    lines = pack_lines([(b["name"], b["year"], b["records"], "; ".join(b["data"]), b["risk"]) for b in breaches])
    return db_run("INSERT INTO EmailScan (user_id, email, breach_count, breach_details, exposed_data, exposure_score, "
                  "risk_level, count_points, data_points, password_points, notes, scan_date) "
                  "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  (user_id, email, len(breaches), lines, "; ".join(exposed), score["score"], score["level"],
                   score["count_points"], score["data_points"], score["password_points"], notes, now()))


def save_username_scan(user_id, username, rows):
    """rows = list of [platform, status, url, message] (see check_username)."""
    found = sum(1 for row in rows if row[1] == FOUND)
    checked = found + sum(1 for row in rows if row[1] == NOT_FOUND)
    return db_run("INSERT INTO UsernameScan (user_id, username, platforms_checked, platforms_found, "
                  "profile_details, scan_date) VALUES (?, ?, ?, ?, ?, ?)",
                  (user_id, username, checked, found, pack_lines(rows), now()))


# =============================================================================
# 4. INTERNET
# =============================================================================
class NetworkError(Exception):
    """kind is 'timeout', 'offline' or 'error'."""

    def __init__(self, kind):
        Exception.__init__(self, kind)
        self.kind = kind


def http_get(url, params=None, headers=None):
    """Asks a web address for data. Returns (status_code, text).
    404, 429, 500 ... are real answers and are returned; only 'no connection' raises NetworkError."""
    if not url.startswith(("https://", "http://")):
        raise NetworkError("error")
    if params:
        url += "?" + urlencode(params)
    request = urllib.request.Request(url, headers=dict({"User-Agent": USER_AGENT}, **(headers or {})))
    try:
        with urllib.request.urlopen(request, timeout=20) as reply:
            return reply.status, reply.read(1_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read(1_000_000).decode("utf-8", "replace")
    except (socket.timeout, TimeoutError):
        raise NetworkError("timeout")
    except urllib.error.URLError as error:
        raise NetworkError("timeout" if isinstance(error.reason, (socket.timeout, TimeoutError)) else "offline")
    except (OSError, http.client.HTTPException, ValueError):
        raise NetworkError("error")


# The APIs send their answer as text written in a format called JSON ({"name": "value", "list": [1, 2]}).
# This project does not use Python's json module. read_reply() below is our own small reader.
STRING_PIECE = re.compile(r'[^"\\\x00-\x1f]*')
NUMBER = re.compile(r"-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def read_reply(text):
    """Turns the text of an API reply into Python data: dict, list, text, number, True/False/None.
    Raises ValueError if the text is not perfectly formed (we never guess)."""
    pos = 0

    def skip_spaces():
        nonlocal pos
        while pos < len(text) and text[pos] in " \t\r\n":
            pos += 1

    def read_hex():                              # the 4 hex digits after \u
        nonlocal pos
        digits = text[pos:pos + 4]
        if not re.fullmatch(r"[0-9a-fA-F]{4}", digits):
            raise ValueError("bad \\u code")
        pos += 4
        return int(digits, 16)

    def read_string():                           # we are standing on the opening quote
        nonlocal pos
        pos += 1
        pieces = []
        while True:
            piece = STRING_PIECE.match(text, pos)
            pieces.append(piece.group())
            pos = piece.end()
            if pos >= len(text):
                raise ValueError("text was not closed")
            char = text[pos]
            pos += 1
            if char == '"':
                return "".join(pieces)
            if char != "\\":
                raise ValueError("bad character inside text")
            escape = text[pos:pos + 1]
            pos += 1
            if escape in ESCAPES:
                pieces.append(ESCAPES[escape])
            elif escape == "u":
                code = read_hex()
                if 0xD800 <= code < 0xDC00 and text.startswith("\\u", pos):      # a pair of \u codes = one emoji
                    before = pos
                    pos += 2
                    low = read_hex()
                    if 0xDC00 <= low < 0xE000:
                        code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                    else:
                        pos = before
                if 0xD800 <= code < 0xE000:
                    code = 0xFFFD                # a lone half of a pair: replace it with a safe symbol
                pieces.append(chr(code))
            else:
                raise ValueError("bad escape")

    def read_value(depth):
        nonlocal pos
        if depth > 50:
            raise ValueError("too deeply nested")
        skip_spaces()
        char = text[pos:pos + 1]
        if char == "{":
            pos += 1
            result = {}
            skip_spaces()
            if text[pos:pos + 1] == "}":
                pos += 1
                return result
            while True:
                skip_spaces()
                if text[pos:pos + 1] != '"':
                    raise ValueError("a name in quotes was expected")
                key = read_string()
                skip_spaces()
                if text[pos:pos + 1] != ":":
                    raise ValueError("':' was expected")
                pos += 1
                result[key] = read_value(depth + 1)
                skip_spaces()
                separator = text[pos:pos + 1]
                pos += 1
                if separator == "}":
                    return result
                if separator != ",":
                    raise ValueError("',' or '}' was expected")
        if char == "[":
            pos += 1
            result = []
            skip_spaces()
            if text[pos:pos + 1] == "]":
                pos += 1
                return result
            while True:
                result.append(read_value(depth + 1))
                skip_spaces()
                separator = text[pos:pos + 1]
                pos += 1
                if separator == "]":
                    return result
                if separator != ",":
                    raise ValueError("',' or ']' was expected")
        if char == '"':
            return read_string()
        for word, value in (("true", True), ("false", False), ("null", None)):
            if text.startswith(word, pos):
                pos += len(word)
                return value
        number = NUMBER.match(text, pos)
        if number is None:
            raise ValueError("unexpected character")
        pos = number.end()
        return float(number.group()) if (number.group(2) or number.group(3)) else int(number.group())

    if text.startswith("\ufeff"):
        pos = 1
    value = read_value(0)
    skip_spaces()
    if pos != len(text):
        raise ValueError("extra text after the reply")
    return value


def ask(url, params=None, headers=None):
    """http_get + read_reply. Returns (status_code, data); data is None if the reply was not readable."""
    status, text = http_get(url, params, headers)
    try:
        return status, read_reply(text)
    except ValueError:
        return status, None


# =============================================================================
# 5. EMAIL EXPOSURE  (XposedOrNot public API - no key needed)
# =============================================================================
# https://api.xposedornot.com/v1/check-email/{email}      200 = list of breach names, 404 {"Error":"Not found"} = none
# https://api.xposedornot.com/v1/breach-analytics?email=  year, records, data types and password storage per breach
# Free limits: about 2 requests/second, 25 per hour, 100 per day (HTTP 429 = limit reached).
XON_URL = "https://api.xposedornot.com/v1"
UNEXPECTED = ("The breach service sent a reply that this app could not understand, so the scan was not completed. "
              "This does not mean the email is safe.")


class ScanError(Exception):
    """The scan could not be completed. The message is shown to the user."""


def ask_email_service(url, params=None):
    """Calls the XposedOrNot API. Every problem raises ScanError - it is NEVER treated as 'no breach'."""
    try:
        status, data = ask(url, params)
    except NetworkError as error:
        raise ScanError({"timeout": "The breach service took too long to respond. Please try again in a moment.",
                         "offline": "The app could not reach the breach service. Please check your internet connection."}
                        .get(error.kind, "A network problem stopped the scan. Please try again."))
    if status == 429:
        raise ScanError("The free XposedOrNot service is limiting requests right now (about 25 per hour and 100 per "
                        "day). Please wait a while and try again.")
    if status in (401, 403):
        raise ScanError("The breach service refused the request (HTTP %d). It may now need an API key." % status)
    if status >= 500:
        raise ScanError("The breach service is temporarily unavailable (HTTP %d). Please try again later." % status)
    if status not in (200, 404):
        raise ScanError("The breach service returned an unexpected status (HTTP %d). %s" % (status, UNEXPECTED))
    return status, data


def check_email(email):
    """Asks the API about one email. Returns a dict, or raises ScanError.
    {'email', 'breaches': [{'name','year','records','data':[...],'risk'}], 'exposed': [...], 'notes': ''}"""
    status, data = ask_email_service(XON_URL + "/check-email/" + quote(email, safe="@"))
    if not isinstance(data, dict):                      # e.g. an HTML error page - never proof of "no breach"
        raise ScanError(UNEXPECTED)

    names = []

    def collect(item):                                  # 'breaches' is a list that contains a list of names
        if isinstance(item, list):
            for sub in item:
                collect(sub)
        elif isinstance(item, str) and item.strip() and item.strip().lower() not in [n.lower() for n in names]:
            names.append(item.strip())

    collect(data.get("breaches"))
    if not names:
        if str(data.get("Error", "")).strip().lower() == "not found" or isinstance(data.get("breaches"), list):
            return {"email": email, "breaches": [], "exposed": [], "notes": ""}     # the documented "no breach" answer
        raise ScanError(UNEXPECTED)

    # Breaches exist. Now try to get the details (year, data types ...). If this fails we say so honestly.
    breaches = {name.lower(): {"name": name, "year": "", "records": "", "data": [], "risk": ""} for name in names}
    notes = ""
    try:
        status, details = ask_email_service(XON_URL + "/breach-analytics", {"email": email})
        listing = details.get("ExposedBreaches") if isinstance(details, dict) else None
        listing = listing.get("breaches_details") if isinstance(listing, dict) else None
        if status != 200 or not isinstance(listing, list) or not listing:
            raise ScanError("the detailed information was empty")
        for item in listing:
            if isinstance(item, dict) and str(item.get("breach", "")).strip():
                name = str(item["breach"]).strip()
                breaches[name.lower()] = {
                    "name": name, "year": str(item.get("xposed_date") or "")[:10],
                    "records": str(item.get("xposed_records") or ""),
                    "data": split_list(str(item.get("xposed_data") or "")),
                    "risk": str(item.get("password_risk") or "").lower()}
    except ScanError as error:
        notes = ("The breach names were found, but the detailed information could not be loaded (%s). Dates and "
                 "exposed data types are missing, and the score uses the breach count only." % error)

    ordered = sorted(breaches.values(), key=lambda b: (-int(b["year"][:4]) if b["year"][:4].isdigit() else 1, b["name"].lower()))
    exposed = []
    for breach in ordered:
        for kind in breach["data"]:
            if kind.lower() not in [e.lower() for e in exposed]:
                exposed.append(kind)
    return {"email": email, "breaches": ordered, "exposed": exposed, "notes": notes}


# ---- the Exposure Score (project-defined, 0-100; built only from facts the API returned) ----
#   score = breach-count points (max 40) + data-sensitivity points (max 40) + password points (max 20)
#   breach count : 0 breaches = 0;  1 breach = 10, then +5 for every extra breach (max 40)
#   data         : points for each DIFFERENT kind of leaked data:
#                  critical 10 (cards, bank, IDs, medical ...), sensitive 6 (phone, address, birth date ...),
#                  personal 3 (names, IP, location ...), basic 1 (email, username), anything else 2
#   passwords    : worst case in any breach: plain text 20, easy-to-crack 15, hard-to-crack 8,
#                  leaked but storage unknown 8, no password leaked 0
#   levels       : 0-19 Low, 20-39 Moderate, 40-69 High, 70-100 Critical
CATEGORY_POINTS = (
    (("email", "username"), 1),
    (("credit", "debit", "bank", "payment", "financial", "social security", "passport", "government", "driver",
      "national id", "tax", "biometric", "medical", "health", "security question", "auth token"), 10),
    (("phone", "physical address", "home address", "postal", "birth", "private message", "chat", "purchase",
      "income", "sexual", "religio", "ethnic"), 6),
    (("name", "ip address", "geographic", "location", "gender", "employer", "job", "social media", "photo",
      "device", "browser", "relationship", "nationalit", "language", "website", "avatar"), 3),
)


def category_points(category):
    text = category.lower()
    if "password" in text:
        return 0                                        # passwords are scored separately below
    for words, points in CATEGORY_POINTS:
        if any(word in text for word in words):
            return points
    return 2


def risk_level(score):
    return "Low" if score < 20 else "Moderate" if score < 40 else "High" if score < 70 else "Critical"


def calculate_score(breach_count, exposed, password_risks):
    """Returns {'score', 'level', 'count_points', 'data_points', 'password_points'}."""
    if breach_count == 0:
        return {"score": 0, "level": "Low", "count_points": 0, "data_points": 0, "password_points": 0}
    count_points = min(40, 10 + 5 * (breach_count - 1))
    data_points = min(40, sum(category_points(kind) for kind in set(k.strip().lower() for k in exposed)))
    risks = set(password_risks)
    if "plaintext" in risks:
        password_points = 20
    elif "easytocrack" in risks:
        password_points = 15
    elif "hardtocrack" in risks or any("password" in kind.lower() for kind in exposed):
        password_points = 8
    else:
        password_points = 0
    score = min(100, count_points + data_points + password_points)
    return {"score": score, "level": risk_level(score), "count_points": count_points,
            "data_points": data_points, "password_points": password_points}


# =============================================================================
# 6. USERNAME FOOTPRINT  (only official public APIs; nothing is scraped or guessed)
# =============================================================================
# Every check returns (status, profile_url, message).
#   GitHub, GitLab, DEV Community : public APIs, no key needed
#   YouTube   : official API, needs a free key (YOUTUBE_API_KEY above); without a key -> Unable to Check


def bad_format(platform):
    return UNABLE, "", "This is not a valid %s username format, so it cannot be looked up there." % platform


def odd_reply(status):
    return UNABLE, "", "Unexpected reply from the service (HTTP %s)." % status


def check_github(name):
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}", name):
        return bad_format("GitHub")
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = "Bearer " + GITHUB_TOKEN
    status, data = ask("https://api.github.com/users/" + name, headers=headers)
    if status == 200 and isinstance(data, dict) and str(data.get("login", "")).lower() == name.lower():
        return FOUND, data.get("html_url") or "https://github.com/" + name, "A public profile exists."
    if status == 404 and isinstance(data, dict):
        return NOT_FOUND, "", "No public profile with this username."
    if status in (403, 429):
        return UNABLE, "", "GitHub is limiting requests (60 per hour without a token). Try again later."
    return odd_reply(status)


def check_gitlab(name):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,255}", name):
        return bad_format("GitLab")
    status, data = ask("https://gitlab.com/api/v4/users", {"username": name})
    if status == 200 and isinstance(data, list):
        for user in data:
            if isinstance(user, dict) and str(user.get("username", "")).lower() == name.lower():
                return FOUND, user.get("web_url") or "https://gitlab.com/" + name, "A public profile exists."
        if not data:
            return NOT_FOUND, "", "No public profile with this username."
    if status in (401, 403):
        return UNABLE, "", "GitLab did not allow an anonymous lookup."
    if status == 429:
        return UNABLE, "", "GitLab is limiting requests right now. Try again later."
    return odd_reply(status)


def check_dev(name):
    if not re.fullmatch(r"[A-Za-z0-9_]{1,30}", name):
        return bad_format("DEV Community")
    status, data = ask("https://dev.to/api/users/by_username", {"url": name},
                       {"Accept": "application/vnd.forem.api-v1+json"})
    if status == 200 and isinstance(data, dict) and str(data.get("username", "")).lower() == name.lower():
        return FOUND, "https://dev.to/" + data["username"], "A public profile exists."
    if status == 404 and isinstance(data, dict):
        return NOT_FOUND, "", "No public profile with this username."
    if status == 429:
        return UNABLE, "", "DEV Community is limiting requests right now. Try again later."
    return odd_reply(status)


def check_youtube(name):
    link = "https://www.youtube.com/@" + name
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,30}", name):
        return bad_format("YouTube")
    if not YOUTUBE_API_KEY:
        return UNABLE, link, "This check needs a free YouTube Data API key (YOUTUBE_API_KEY at the top of this file)."
    status, data = ask("https://www.googleapis.com/youtube/v3/channels",
                       {"part": "id,snippet", "forHandle": "@" + name, "key": YOUTUBE_API_KEY})
    if status == 200 and isinstance(data, dict):
        if data.get("items"):
            return FOUND, link, "A channel with this handle exists."
        return NOT_FOUND, "", "No channel with this handle."
    if status in (400, 403):
        return UNABLE, link, "YouTube refused the request (wrong key, API not enabled, or the daily quota is used up)."
    return odd_reply(status)


PLATFORMS = [("GitHub", check_github), ("GitLab", check_gitlab), ("DEV Community", check_dev), ("YouTube", check_youtube)]


def check_username(username):
    """Checks one username on every platform (in parallel, so it is faster).
    Returns a list of [platform, status, url, message]. Any problem becomes 'Unable to Check'."""
    def one_platform(item):
        platform, function = item
        try:
            status, url, message = function(username)
        except NetworkError as error:
            status, url, message = UNABLE, "", {"timeout": "The request timed out.",
                                                "offline": "Could not connect (check your internet connection)."
                                                }.get(error.kind, "A network problem stopped this check.")
        except Exception:
            status, url, message = UNABLE, "", "An unexpected error stopped this check."
        return [platform, status, url, message]

    with ThreadPoolExecutor(max_workers=len(PLATFORMS)) as pool:
        return list(pool.map(one_platform, PLATFORMS))


# =============================================================================
# 7. SCREENS (Tkinter)
# =============================================================================
BG, WHITE, BORDER, TEXT, MUTED = "#F3F6FA", "#FFFFFF", "#DCE3EB", "#1B2733", "#66758A"
BLUE, BLUE_DARK, BLUE_SOFT, PANEL = "#2563C7", "#1D4FA3", "#E7EFFB", "#153E7A"
TEAL, TEAL_DARK, TEAL_SOFT = "#0E9F8E", "#0B7F72", "#E1F5F2"
FONT = "Segoe UI"
MESSAGE_COLORS = {"error": ("#B42318", "#FDECEA"), "success": ("#1E8E5A", "#E6F6EE"),
                  "warning": ("#8A5B00", "#FFF4D6"), "info": ("#1D4FA3", "#E7EFFB")}
RISK_COLORS = {"Low": "#1E8E5A", "Moderate": "#C99700", "High": "#E0702B", "Critical": "#C0392B"}
STATUS_COLORS = {FOUND: "#1E8E5A", NOT_FOUND: "#66758A", UNABLE: "#8A5B00"}


def setup_styles(root):
    """Colours for the ttk widgets (buttons, entry boxes, tables, progress bar)."""
    root.configure(bg=BG)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TEntry", fieldbackground=WHITE, bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=7)
    for name, background, hover, foreground in (("Blue", BLUE, BLUE_DARK, "white"), ("Teal", TEAL, TEAL_DARK, "white"),
                                               ("Light", WHITE, BLUE_SOFT, BLUE), ("Red", WHITE, "#FDECEA", "#B42318")):
        style.configure(name + ".TButton", background=background, foreground=foreground, bordercolor=BORDER,
                        lightcolor=background, darkcolor=background, focuscolor=background, padding=(14, 8),
                        font=(FONT, 10, "bold"))
        style.map(name + ".TButton", background=[("active", hover), ("disabled", "#B8C4D6")])
    style.configure("Treeview", rowheight=26, font=(FONT, 10), background=WHITE, fieldbackground=WHITE, borderwidth=0)
    style.configure("Treeview.Heading", font=(FONT, 10, "bold"), background="#EEF2F6", relief="flat", padding=6)
    style.map("Treeview", background=[("selected", BLUE_SOFT)], foreground=[("selected", TEXT)])
    style.configure("Teal.Horizontal.TProgressbar", background=TEAL, troughcolor="#E3E9F0")


def card(parent):
    """A white panel with a thin border."""
    return tk.Frame(parent, bg=WHITE, highlightbackground=BORDER, highlightthickness=1)


def text_label(parent, text="", size=10, bold=False, color=TEXT, bg=WHITE, wrap=0):
    return tk.Label(parent, text=text, bg=bg, fg=color, font=(FONT, size, "bold" if bold else "normal"),
                    anchor="w", justify="left", wraplength=wrap)


def message_box(parent, row, wrap, column=0, columnspan=1):
    """A coloured message line that is hidden until show_message() gives it text."""
    label = tk.Label(parent, wraplength=wrap, justify="left", anchor="w", padx=10, pady=8, font=(FONT, 10))
    label.grid(row=row, column=column, columnspan=columnspan, sticky="ew", pady=(0, 8))
    label.grid_remove()
    return label


def show_message(label, text, kind="info"):
    """kind = 'error', 'success', 'warning' or 'info'. Empty text hides the message."""
    if not text:
        label.grid_remove()
        return
    foreground, background = MESSAGE_COLORS[kind]
    label.config(text=text, fg=foreground, bg=background)
    label.grid()


def make_table(parent, columns, height):
    """columns = [(key, heading, width), ...]. Returns (frame, table)."""
    frame = tk.Frame(parent, bg=WHITE, highlightbackground=BORDER, highlightthickness=1)
    table = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", height=height, selectmode="browse")
    for key, heading, width in columns:
        table.heading(key, text=heading, anchor="w")
        table.column(key, width=width, minwidth=40, anchor="w")
    scrollbar = ttk.Scrollbar(frame, orient="vertical", command=table.yview)
    table.configure(yscrollcommand=scrollbar.set)
    table.pack(side="left", fill="both", expand=True)
    scrollbar.pack(side="right", fill="y")
    return frame, table


def fill_table(table, rows):
    """rows = [(id, (value, value, ...), colour_tag_or_None), ...]"""
    table.delete(*table.get_children())
    for row_id, values, tag in rows:
        table.insert("", "end", iid=row_id, values=values, tags=(tag,) if tag else ())


def selected_id(table):
    selection = table.selection()
    return selection[0] if selection else None


def run_in_background(widget, work, done):
    """Runs work() in a separate thread so the window never freezes during slow internet calls.
    When it finishes, done(result, error) is called back in the window's own thread
    (only that thread may touch widgets)."""
    results = queue.Queue()

    def worker():
        try:
            results.put((work(), None))
        except Exception as error:
            results.put((None, error))

    def check_for_result():
        try:
            if not widget.winfo_exists():                # e.g. the user logged out meanwhile
                return
        except tk.TclError:
            return
        try:
            result, error = results.get_nowait()
        except queue.Empty:
            widget.after(100, check_for_result)
            return
        done(result, error)

    threading.Thread(target=worker, daemon=True).start()
    widget.after(100, check_for_result)


# -----------------------------------------------------------------------------
# Login / Register screen
# -----------------------------------------------------------------------------
class AuthScreen(tk.Frame):
    def __init__(self, parent, app, notice=None):
        tk.Frame.__init__(self, parent, bg=BG)
        self.app = app
        side = tk.Frame(self, bg=PANEL, width=380)                       # blue panel on the left
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text=APP_TITLE, bg=PANEL, fg="white", font=(FONT, 26, "bold"), wraplength=320,
                 justify="center").place(relx=0.5, rely=0.5, anchor="center")

        area = tk.Frame(self, bg=BG)
        area.pack(side="left", fill="both", expand=True)
        panel = card(area)
        panel.place(relx=0.5, rely=0.5, anchor="center")
        self.form = tk.Frame(panel, bg=WHITE)
        self.form.pack(padx=34, pady=28)
        self.show_login(notice)

    # ---- helpers that build the form ----
    def start_form(self, title, subtitle):
        for child in self.form.winfo_children():
            child.destroy()
        self.row = 0
        text_label(self.form, title, 20, True).grid(row=0, column=0, sticky="w")
        text_label(self.form, subtitle, 10, color=MUTED).grid(row=1, column=0, sticky="w", pady=(2, 12))
        self.message = message_box(self.form, 2, 340)
        self.row = 3

    def add_field(self, label, secret=False):
        text_label(self.form, label, 9, True).grid(row=self.row, column=0, sticky="w")
        variable = tk.StringVar()
        entry = ttk.Entry(self.form, textvariable=variable, width=38, font=(FONT, 11), show="\u2022" if secret else "")
        entry.grid(row=self.row + 1, column=0, sticky="ew", pady=(3, 10))
        self.row += 2
        return variable, entry

    def add_button(self, text, command):
        ttk.Button(self.form, text=text, style="Blue.TButton", command=command).grid(row=self.row, column=0, sticky="ew", pady=(6, 0))
        self.row += 1

    def add_link(self, text, link_text, command):
        line = tk.Frame(self.form, bg=WHITE)
        line.grid(row=self.row, column=0, pady=(14, 0))
        text_label(line, text, 10, color=MUTED).pack(side="left")
        link = tk.Label(line, text=" " + link_text, bg=WHITE, fg=BLUE, font=(FONT, 10, "bold"), cursor="hand2")
        link.pack(side="left")
        link.bind("<Button-1>", lambda event: command())

    # ---- the two forms ----
    def show_login(self, notice=None, username=""):
        self.start_form("Welcome back", "Log in to see your digital footprint reports.")
        self.login_name, name_entry = self.add_field("Username")
        self.login_password, password_entry = self.add_field("Password", secret=True)
        self.add_button("Log in", self.do_login)
        self.add_link("New here?", "Create an account", self.show_register)
        password_entry.bind("<Return>", lambda event: self.do_login())
        self.login_name.set(username)
        if notice:
            show_message(self.message, notice[1], notice[0])

    def show_register(self):
        self.start_form("Create your account", "Your scan history stays private to your account.")
        self.reg_name, e1 = self.add_field("Full name")
        self.reg_username, e2 = self.add_field("Username")
        self.reg_email, e3 = self.add_field("Email address")
        self.reg_password, e4 = self.add_field("Password (8+ characters, with a letter and a number)", secret=True)
        self.reg_confirm, e5 = self.add_field("Confirm password", secret=True)
        self.add_button("Create account", self.do_register)
        self.add_link("Already have an account?", "Log in", self.show_login)
        e5.bind("<Return>", lambda event: self.do_register())

    # ---- what the buttons do ----
    def do_login(self):
        username, password = self.login_name.get().strip(), self.login_password.get()
        if not username or not password:
            show_message(self.message, "Please enter both your username and password.", "error")
            return
        user = find_user(username)
        if user is None:
            hash_password(password)             # spend the same time as a real check (hides which usernames exist)
            ok = False
        else:
            ok = password_matches(password, user["password_hash"], user["password_salt"])
        if not ok:
            self.login_password.set("")
            show_message(self.message, "Invalid username or password. Please try again.", "error")
            return
        self.app.login(user)

    def do_register(self):
        full_name = " ".join(self.reg_name.get().split())
        username, email = self.reg_username.get().strip(), self.reg_email.get().strip().lower()
        password, confirm = self.reg_password.get(), self.reg_confirm.get()
        problem = None
        if len(full_name) < 2 or not any(c.isalpha() for c in full_name):
            problem = "Please enter your full name."
        elif not ACCOUNT_NAME_PATTERN.match(username):
            problem = "Username must be 3-30 characters: letters, numbers, dots, hyphens or underscores (no spaces)."
        elif not valid_email(email):
            problem = "That does not look like a valid email address (for example: name@example.com)."
        else:
            problem = password_problem(password)
            if problem is None and password != confirm:
                problem = "The two passwords do not match."
        if problem:
            show_message(self.message, problem, "error")
            return
        password_hash, salt = hash_password(password)
        try:
            add_user(full_name, username, email, password_hash, salt)
        except sqlite3.IntegrityError:
            show_message(self.message, "That username is already taken. Please choose another one.", "error")
            return
        self.show_login(("success", "Account created successfully. You can now log in."), username)


# -----------------------------------------------------------------------------
# Dashboard
# -----------------------------------------------------------------------------
class DashboardPage(tk.Frame):
    def __init__(self, parent, app):
        tk.Frame.__init__(self, parent, bg=BG)
        self.app = app

        hero = tk.Frame(self, bg=BLUE)
        hero.pack(fill="x", padx=24, pady=(24, 16))
        self.welcome = tk.Label(hero, bg=BLUE, fg="white", font=(FONT, 20, "bold"), anchor="w")
        self.welcome.pack(fill="x", padx=24, pady=(20, 2))
        tk.Label(hero, text="Check whether your email addresses appear in known data breaches, and where your "
                            "usernames are publicly visible.", bg=BLUE, fg="#DCE8FA", font=(FONT, 10), anchor="w",
                 justify="left", wraplength=740).pack(fill="x", padx=24, pady=(0, 20))

        stats = tk.Frame(self, bg=BG)
        stats.pack(fill="x", padx=24)
        stats.grid_columnconfigure(0, weight=1, uniform="stat")
        stats.grid_columnconfigure(1, weight=1, uniform="stat")
        self.email_count, self.email_latest = self.stat_card(stats, 0, "Email Exposure", BLUE, "Email scans performed", "email")
        self.user_count, self.user_latest = self.stat_card(stats, 1, "Username Footprint", TEAL, "Username scans performed", "username")

        about = card(self)
        about.pack(fill="x", padx=24, pady=16)
        text_label(about, "How this app works", 13, True).pack(fill="x", padx=20, pady=(16, 4))
        text_label(about, "Email Exposure: enter any email address. The app asks the public XposedOrNot breach database "
                          "whether it appears in known breaches and shows the breaches, the kinds of data that leaked "
                          "and a project-defined Exposure Score from 0 to 100.\n\n"
                          "Username Footprint: enter a username. The app checks supported platforms through their "
                          "public APIs and reports Found, Not Found or Unable to Check. It never guesses.\n\n"
                          "Privacy: this app only checks sources it can legitimately access, so it cannot guarantee that "
                          "your information was never exposed. Your scans are stored only on this computer and are "
                          "visible only to your account.", 10, color=MUTED, wrap=760).pack(fill="x", padx=20, pady=(0, 18))

    def stat_card(self, parent, column, title, color, caption, page):
        box = card(parent)
        box.grid(row=0, column=column, sticky="nsew", padx=(0, 8) if column == 0 else (8, 0))
        text_label(box, title, 14, True).pack(fill="x", padx=20, pady=(18, 0))
        count = tk.Label(box, text="0", bg=WHITE, fg=color, font=(FONT, 34, "bold"), anchor="w")
        count.pack(fill="x", padx=20)
        text_label(box, caption, 10, color=MUTED).pack(fill="x", padx=20)
        latest = text_label(box, "", 10, wrap=360)
        latest.pack(fill="x", padx=20, pady=(10, 12))
        ttk.Button(box, text="Open " + title + "  \u2192", style="Blue.TButton" if page == "email" else "Teal.TButton",
                   command=lambda: self.app.open_page(page)).pack(anchor="w", padx=20, pady=(0, 18))
        return count, latest

    def refresh(self):
        user = self.app.user
        self.welcome.config(text="Welcome back, %s" % user["full_name"].split()[0])
        emails, usernames = list_scans("EmailScan", user["user_id"]), list_scans("UsernameScan", user["user_id"])
        self.email_count.config(text=str(len(emails)))
        self.user_count.config(text=str(len(usernames)))
        if emails:
            last = emails[0]
            self.email_latest.config(text="Latest scan: %s \u00B7 %s risk \u00B7 %s" % (last["email"], last["risk_level"], nice_date(last["scan_date"])))
        else:
            self.email_latest.config(text="No email scans yet. Scan your first email address to begin.")
        if usernames:
            last = usernames[0]
            self.user_latest.config(text="Latest check: %s \u00B7 %d profile(s) found \u00B7 %s" % (last["username"], last["platforms_found"], nice_date(last["scan_date"])))
        else:
            self.user_latest.config(text="No username checks yet. Check your first username to begin.")


# -----------------------------------------------------------------------------
# Email Exposure page: scan box (top), report (left), this user's history (right)
# -----------------------------------------------------------------------------
def email_row_to_report(row):
    """Turns a saved EmailScan row into the dictionary the report area shows."""
    breaches = [{"name": n, "year": y, "records": r, "data": split_list(d), "risk": k}
                for n, y, r, d, k in unpack_lines(row["breach_details"], 5)]
    return {"scan_id": row["scan_id"], "email": row["email"], "date": row["scan_date"], "breaches": breaches,
            "exposed": split_list(row["exposed_data"]), "score": row["exposure_score"], "level": row["risk_level"],
            "points": (row["count_points"], row["data_points"], row["password_points"]), "notes": row["notes"]}


class EmailPage(tk.Frame):
    def __init__(self, parent, app):
        tk.Frame.__init__(self, parent, bg=BG)
        self.app = app
        self.busy = False
        self.shown_id = None                              # scan_id of the report on screen
        self.grid_columnconfigure(0, weight=1, uniform="cols")
        self.grid_columnconfigure(1, weight=1, uniform="cols")
        self.grid_rowconfigure(2, weight=1)

        text_label(self, "Email Exposure", 20, True, bg=BG).grid(row=0, column=0, columnspan=2, sticky="w", padx=24, pady=(16, 8))

        # ---- scan box ----
        scan = card(self)
        scan.grid(row=1, column=0, columnspan=2, sticky="ew", padx=24, pady=(0, 12))
        box = tk.Frame(scan, bg=WHITE)
        box.pack(fill="x", padx=18, pady=14)
        box.grid_columnconfigure(0, weight=1)
        text_label(box, "Scan an email address (any address, not only your own)", 11, True).grid(row=0, column=0, columnspan=2, sticky="w")
        self.email_var = tk.StringVar()
        entry = ttk.Entry(box, textvariable=self.email_var, font=(FONT, 11))
        entry.grid(row=1, column=0, sticky="ew", pady=8)
        entry.bind("<Return>", lambda event: self.start_scan())
        self.scan_button = ttk.Button(box, text="Scan Email", style="Blue.TButton", command=self.start_scan)
        self.scan_button.grid(row=1, column=1, padx=(10, 0))
        self.progress = ttk.Progressbar(box, mode="indeterminate", style="Teal.Horizontal.TProgressbar")
        self.progress.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.progress.grid_remove()
        self.message = message_box(box, 3, 780, columnspan=2)

        # ---- report (left) ----
        self.report_card = card(self)
        self.report_card.grid(row=2, column=0, sticky="nsew", padx=(24, 8), pady=(0, 18))
        self.report_card.grid_columnconfigure(0, weight=1)
        self.placeholder = text_label(self.report_card, "Your report will appear here after you run a scan, or open "
                                      "an old scan from the history.", 10, color=MUTED, wrap=350)
        self.placeholder.grid(row=0, column=0, sticky="nw", padx=20, pady=20)
        body = self.report_body = tk.Frame(self.report_card, bg=WHITE)
        body.grid(row=0, column=0, sticky="nsew", padx=18, pady=14)
        body.grid_columnconfigure(0, weight=1)
        top = tk.Frame(body, bg=WHITE)
        top.grid(row=0, column=0, sticky="w")
        self.score_label = tk.Label(top, bg=WHITE, font=(FONT, 30, "bold"))
        self.score_label.pack(side="left")
        text_label(top, " / 100", 12, color=MUTED).pack(side="left", pady=(14, 0))
        self.level_label = tk.Label(top, fg="white", font=(FONT, 9, "bold"), padx=10, pady=3)
        self.level_label.pack(side="left", padx=12, pady=(14, 0))
        self.facts_label = text_label(body, wrap=360)
        self.facts_label.grid(row=1, column=0, sticky="ew", pady=4)
        self.note = message_box(body, 2, 360)
        self.exposed_label = text_label(body, wrap=360)
        self.exposed_label.grid(row=3, column=0, sticky="ew", pady=4)
        self.breach_frame, self.breach_table = make_table(body, [("name", "Breach", 100), ("year", "Date", 50), ("records", "Records", 80), ("data", "Data exposed", 130)], 4)
        self.breach_frame.grid(row=4, column=0, sticky="ew", pady=6)
        self.how_label = text_label(body, size=9, color=MUTED, wrap=360)
        self.how_label.grid(row=5, column=0, sticky="ew")
        body.grid_remove()

        # ---- history (right) ----
        history = card(self)
        history.grid(row=2, column=1, sticky="nsew", padx=(8, 24), pady=(0, 18))
        inner = tk.Frame(history, bg=WHITE)
        inner.pack(fill="both", expand=True, padx=18, pady=14)
        inner.grid_columnconfigure(0, weight=1)
        inner.grid_rowconfigure(2, weight=1)
        text_label(inner, "Email Scan History", 13, True).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.history_message = message_box(inner, 1, 330)
        frame, self.history_table = make_table(inner, [("email", "Email address", 130), ("date", "Scan date", 105),
                                                       ("count", "Breaches", 60), ("risk", "Risk", 65)], 10)
        frame.grid(row=2, column=0, sticky="nsew")
        for level in ("High", "Critical"):
            self.history_table.tag_configure(level, foreground=RISK_COLORS[level])
        self.history_table.bind("<Double-1>", lambda event: self.open_selected())
        buttons = tk.Frame(inner, bg=WHITE)
        buttons.grid(row=3, column=0, sticky="w", pady=(10, 0))
        ttk.Button(buttons, text="Open Report", style="Light.TButton", command=self.open_selected).pack(side="left")
        ttk.Button(buttons, text="Delete Selected", style="Red.TButton", command=self.delete_selected).pack(side="left", padx=8)

    # ---- scanning ----
    def start_scan(self):
        if self.busy:
            return
        email = self.email_var.get().strip().lower()
        if not valid_email(email):
            show_message(self.message, "Please enter a valid email address (for example: name@example.com).", "error")
            return
        self.busy = True
        show_message(self.message, "")
        self.scan_button.state(["disabled"])
        self.progress.grid()
        self.progress.start(12)
        user_id = self.app.user["user_id"]                # remembered now, so the result is saved for the right user
        run_in_background(self, lambda: check_email(email), lambda result, error: self.scan_finished(user_id, result, error))

    def scan_finished(self, user_id, result, error):
        self.busy = False
        self.progress.stop()
        self.progress.grid_remove()
        self.scan_button.state(["!disabled"])
        if error is not None:
            reason = str(error) if isinstance(error, ScanError) else "Something unexpected happened. Please try again."
            show_message(self.message, reason + "\n\nNo result was saved. A failed scan does not mean the email is safe.", "error")
            return
        score = calculate_score(len(result["breaches"]), result["exposed"], [b["risk"] for b in result["breaches"]])
        try:
            scan_id = save_email_scan(user_id, result["email"], result["breaches"], result["exposed"], score, result["notes"])
        except sqlite3.Error:
            show_message(self.message, "The scan finished, but it could not be saved (database problem). Please try again.", "error")
            return
        count = len(result["breaches"])
        if count:
            show_message(self.message, "Scan complete: %d known breach%s found for this email." % (count, "" if count == 1 else "es"), "warning")
        else:
            show_message(self.message, "Scan complete: no known breach was found.", "success")
        self.show_report(email_row_to_report(get_scan("EmailScan", user_id, scan_id)))
        self.refresh()

    # ---- report ----
    def show_report(self, report):
        self.shown_id = report["scan_id"]
        color = RISK_COLORS[report["level"]]
        count = len(report["breaches"])
        self.score_label.config(text=str(report["score"]), fg=color)
        self.level_label.config(text=report["level"].upper() + " RISK", bg=color)
        self.facts_label.config(text="Scanned email:  %s\nBreaches found:  %d\nScan date:  %s\nData source:  XposedOrNot  (saved to your history)"
                                % (report["email"], count, nice_date(report["date"])))
        if count == 0:
            show_message(self.note, "No known breach was found for this email in the checked database (XposedOrNot). "
                                    "This does NOT guarantee the email has never been exposed - it only means it does "
                                    "not appear in the breaches this service knows about.", "success")
        elif report["notes"]:
            show_message(self.note, report["notes"], "warning")
        else:
            show_message(self.note, "")
        self.exposed_label.config(text=("Exposed data categories:  " + ", ".join(report["exposed"])) if report["exposed"] else "")
        rows = []
        for index, b in enumerate(report["breaches"]):
            records = format(int(b["records"]), ",") if b["records"].isdigit() else "\u2014"
            rows.append((str(index), (b["name"], b["year"] or "Unknown", records, ", ".join(b["data"]) or "Not available"), None))
        fill_table(self.breach_table, rows)
        if count:
            self.breach_frame.grid()                    # show the table only when there are breaches
        else:
            self.breach_frame.grid_remove()
        points = report["points"]
        how = ("How the score was calculated: no known breaches were found, so the score is 0." if count == 0 else
               "How the score was calculated: breach count %d (max 40) + sensitivity of exposed data %d (max 40) + "
               "password exposure %d (max 20) = %d out of 100." % (points + (report["score"],)))
        self.how_label.config(text=how + "\nThe Exposure Score is a project-defined indicator, not an official security rating.")
        self.placeholder.grid_remove()
        self.report_body.grid()

    def hide_report(self):
        self.shown_id = None
        self.report_body.grid_remove()
        self.placeholder.grid()

    # ---- history ----
    def refresh(self):
        rows = list_scans("EmailScan", self.app.user["user_id"])
        fill_table(self.history_table, [(str(r["scan_id"]), (r["email"], nice_date(r["scan_date"]), r["breach_count"], r["risk_level"]),
                                         r["risk_level"] if r["risk_level"] in ("High", "Critical") else None) for r in rows])
        show_message(self.history_message, "" if rows else "No email scans yet. Your scans will appear here.", "info")

    def open_selected(self):
        scan_id = selected_id(self.history_table)
        if scan_id is None:
            show_message(self.history_message, "Select a scan from the table first.", "info")
            return
        row = get_scan("EmailScan", self.app.user["user_id"], int(scan_id))      # also checks the scan belongs to this user
        if row is None:
            show_message(self.history_message, "That scan could not be found.", "error")
            self.refresh()
            return
        show_message(self.history_message, "")
        self.show_report(email_row_to_report(row))

    def delete_selected(self):
        scan_id = selected_id(self.history_table)
        if scan_id is None:
            show_message(self.history_message, "Select a scan from the table first.", "info")
            return
        email = self.history_table.item(scan_id, "values")[0]
        if not messagebox.askyesno("Delete scan record", "Delete the saved scan for %s?\n\nThis only removes the record "
                                   "from your history and cannot be undone." % email, icon="warning", parent=self):
            return
        delete_scan("EmailScan", self.app.user["user_id"], int(scan_id))
        if self.shown_id == int(scan_id):
            self.hide_report()
        self.refresh()


# -----------------------------------------------------------------------------
# Username Footprint page: same layout as the email page, but completely separate
# -----------------------------------------------------------------------------
UNABLE_EXPLANATION = ("\"Unable to Check\" = the app could not get a reliable answer (missing key, rate limit, timeout or blocked "
                      "request). It does NOT mean the profile does or does not exist.")


class UsernamePage(tk.Frame):
    def __init__(self, parent, app):
        tk.Frame.__init__(self, parent, bg=BG)
        self.app = app
        self.busy = False
        self.shown_id = None
        self.result_rows = {}                             # table row id -> [platform, status, url, message]
        self.history_names = {}                           # scan_id -> username (for the delete question)
        self.grid_columnconfigure(0, weight=1, uniform="cols")
        self.grid_columnconfigure(1, weight=1, uniform="cols")
        self.grid_rowconfigure(2, weight=1)

        text_label(self, "Username Footprint", 20, True, bg=BG).grid(row=0, column=0, columnspan=2, sticky="w", padx=24, pady=(16, 8))

        # ---- check box ----
        scan = card(self)
        scan.grid(row=1, column=0, columnspan=2, sticky="ew", padx=24, pady=(0, 12))
        box = tk.Frame(scan, bg=WHITE)
        box.pack(fill="x", padx=18, pady=14)
        box.grid_columnconfigure(0, weight=1)
        text_label(box, "Check a username", 11, True).grid(row=0, column=0, columnspan=2, sticky="w")
        self.username_var = tk.StringVar()
        entry = ttk.Entry(box, textvariable=self.username_var, font=(FONT, 11))
        entry.grid(row=1, column=0, sticky="ew", pady=8)
        entry.bind("<Return>", lambda event: self.start_scan())
        self.check_button = ttk.Button(box, text="Check Username", style="Teal.TButton", command=self.start_scan)
        self.check_button.grid(row=1, column=1, padx=(10, 0))
        self.progress = ttk.Progressbar(box, mode="indeterminate", style="Teal.Horizontal.TProgressbar")
        self.progress.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.progress.grid_remove()
        self.message = message_box(box, 3, 780, columnspan=2)
        text_label(box, "GitHub, GitLab and DEV Community work without a key. YouTube needs a free API key "
                        "(see the top of this file); without it YouTube shows Unable to Check.", 9, color=MUTED, wrap=780).grid(row=4, column=0, columnspan=2, sticky="w")

        # ---- report (left) ----
        self.report_card = card(self)
        self.report_card.grid(row=2, column=0, sticky="nsew", padx=(24, 8), pady=(0, 18))
        self.report_card.grid_columnconfigure(0, weight=1)
        self.placeholder = text_label(self.report_card, "Your report will appear here after you check a username, or "
                                      "open an old check from the history.", 10, color=MUTED, wrap=350)
        self.placeholder.grid(row=0, column=0, sticky="nw", padx=20, pady=20)
        body = self.report_body = tk.Frame(self.report_card, bg=WHITE)
        body.grid(row=0, column=0, sticky="nsew", padx=18, pady=14)
        body.grid_columnconfigure(0, weight=1)
        text_label(body, "Footprint Report", 14, True).grid(row=0, column=0, sticky="w")
        self.facts_label = text_label(body, wrap=360)
        self.facts_label.grid(row=1, column=0, sticky="ew", pady=4)
        self.note = message_box(body, 2, 360)
        frame, self.result_table = make_table(body, [("platform", "Platform", 95), ("status", "Status", 95), ("info", "Profile link / details", 170)], 6)
        frame.grid(row=3, column=0, sticky="ew", pady=6)
        for status, color in STATUS_COLORS.items():
            self.result_table.tag_configure(status, foreground=color)
        self.result_table.bind("<<TreeviewSelect>>", lambda event: self.show_detail())
        self.result_table.bind("<Double-1>", lambda event: self.open_link())
        self.detail_label = text_label(body, "Select a platform to see the full explanation.", 10, color=MUTED, wrap=360)
        self.detail_label.grid(row=4, column=0, sticky="ew", pady=4)
        ttk.Button(body, text="Open Selected Link", style="Light.TButton", command=self.open_link).grid(row=5, column=0, sticky="w", pady=(4, 0))
        body.grid_remove()

        # ---- history (right) ----
        history = card(self)
        history.grid(row=2, column=1, sticky="nsew", padx=(8, 24), pady=(0, 18))
        inner = tk.Frame(history, bg=WHITE)
        inner.pack(fill="both", expand=True, padx=18, pady=14)
        inner.grid_columnconfigure(0, weight=1)
        inner.grid_rowconfigure(2, weight=1)
        text_label(inner, "Username Scan History", 13, True).grid(row=0, column=0, sticky="w", pady=(0, 8))
        self.history_message = message_box(inner, 1, 330)
        frame, self.history_table = make_table(inner, [("username", "Username", 120), ("date", "Scan date", 105),
                                                       ("found", "Found", 50), ("checked", "Checked", 60)], 10)
        frame.grid(row=2, column=0, sticky="nsew")
        self.history_table.bind("<Double-1>", lambda event: self.open_selected())
        buttons = tk.Frame(inner, bg=WHITE)
        buttons.grid(row=3, column=0, sticky="w", pady=(10, 0))
        ttk.Button(buttons, text="Open Report", style="Light.TButton", command=self.open_selected).pack(side="left")
        ttk.Button(buttons, text="Delete Selected", style="Red.TButton", command=self.delete_selected).pack(side="left", padx=8)

    # ---- checking ----
    def start_scan(self):
        if self.busy:
            return
        username = self.username_var.get().strip().lstrip("@")
        if not SCAN_NAME_PATTERN.match(username):
            show_message(self.message, "Usernames must be 3-39 characters: letters, numbers, dots, hyphens or underscores (no spaces).", "error")
            return
        self.busy = True
        show_message(self.message, "")
        self.check_button.state(["disabled"])
        self.progress.grid()
        self.progress.start(12)
        user_id = self.app.user["user_id"]
        run_in_background(self, lambda: check_username(username), lambda rows, error: self.scan_finished(user_id, username, rows, error))

    def scan_finished(self, user_id, username, rows, error):
        self.busy = False
        self.progress.stop()
        self.progress.grid_remove()
        self.check_button.state(["!disabled"])
        if error is not None:
            show_message(self.message, "Something unexpected happened while checking this username. No result was saved.", "error")
            return
        try:
            scan_id = save_username_scan(user_id, username, rows)
        except sqlite3.Error:
            show_message(self.message, "The check finished, but it could not be saved (database problem). Please try again.", "error")
            return
        found = sum(1 for row in rows if row[1] == FOUND)
        if found + sum(1 for row in rows if row[1] == NOT_FOUND) == 0:
            show_message(self.message, "The check finished, but none of the platforms could be checked.", "warning")
        else:
            show_message(self.message, "Check complete: %d public profile%s found." % (found, "" if found == 1 else "s"), "success")
        self.show_report(get_scan("UsernameScan", user_id, scan_id))
        self.refresh()

    # ---- report ----
    def show_report(self, row):
        rows = unpack_lines(row["profile_details"], 4)
        found = sum(1 for r in rows if r[1] == FOUND)
        not_found = sum(1 for r in rows if r[1] == NOT_FOUND)
        unable = sum(1 for r in rows if r[1] == UNABLE)
        self.shown_id = row["scan_id"]
        self.facts_label.config(text="Searched username:  %s\nScan date:  %s\nPlatforms checked: %d    Profiles found: %d    "
                                     "Not found: %d    Unable to check: %d" % (row["username"], nice_date(row["scan_date"]),
                                                                                found + not_found, found, not_found, unable))
        if found + not_found == 0:
            show_message(self.note, "None of the platforms could be checked, so there is no result for this username. " + UNABLE_EXPLANATION, "warning")
        elif unable:
            show_message(self.note, UNABLE_EXPLANATION, "info")
        else:
            show_message(self.note, "")
        self.result_rows = {}
        table_rows = []
        for index, r in enumerate(rows):
            self.result_rows[str(index)] = r
            table_rows.append((str(index), (r[0], r[1], (r[2] or "\u2014") if r[1] == FOUND else r[3]), r[1]))
        fill_table(self.result_table, table_rows)
        self.detail_label.config(text="Select a platform to see the full explanation.", fg=MUTED)
        self.placeholder.grid_remove()
        self.report_body.grid()

    def hide_report(self):
        self.shown_id = None
        self.report_body.grid_remove()
        self.placeholder.grid()

    def show_detail(self):
        r = self.result_rows.get(selected_id(self.result_table))
        if r is None:
            return
        text = "%s: %s. %s" % (r[0], r[1], r[3])
        if r[2]:
            text += "\nProfile: " + r[2] if r[1] == FOUND else "\nLink you can open yourself (the app could not verify it): " + r[2]
        self.detail_label.config(text=text, fg=TEXT)

    def open_link(self):
        r = self.result_rows.get(selected_id(self.result_table))
        if r is None:
            show_message(self.message, "Select a platform in the report table first.", "info")
        elif not r[2] or not r[2].startswith(("https://", "http://")):
            show_message(self.message, "There is no link to open for %s." % r[0], "info")
        else:
            webbrowser.open(r[2])

    # ---- history ----
    def refresh(self):
        rows = list_scans("UsernameScan", self.app.user["user_id"])
        self.history_names = {str(r["scan_id"]): r["username"] for r in rows}
        fill_table(self.history_table, [(str(r["scan_id"]), (r["username"], nice_date(r["scan_date"]), r["platforms_found"],
                                                             r["platforms_checked"]), None) for r in rows])
        show_message(self.history_message, "" if rows else "No username checks yet. Your checks will appear here.", "info")

    def open_selected(self):
        scan_id = selected_id(self.history_table)
        if scan_id is None:
            show_message(self.history_message, "Select a scan from the table first.", "info")
            return
        row = get_scan("UsernameScan", self.app.user["user_id"], int(scan_id))
        if row is None:
            show_message(self.history_message, "That scan could not be found.", "error")
            self.refresh()
            return
        show_message(self.history_message, "")
        self.show_report(row)

    def delete_selected(self):
        scan_id = selected_id(self.history_table)
        if scan_id is None:
            show_message(self.history_message, "Select a scan from the table first.", "info")
            return
        if not messagebox.askyesno("Delete scan record", "Delete the saved check for \"%s\"?\n\nThis only removes the record "
                                   "from your history and cannot be undone." % self.history_names.get(scan_id, "this username"),
                                   icon="warning", parent=self):
            return
        delete_scan("UsernameScan", self.app.user["user_id"], int(scan_id))
        if self.shown_id == int(scan_id):
            self.hide_report()
        self.refresh()


# =============================================================================
# 8. THE APPLICATION WINDOW  (login -> sidebar + pages -> logout)
# =============================================================================
class App(tk.Tk):
    def __init__(self):
        tk.Tk.__init__(self)
        self.title(APP_TITLE)
        setup_styles(self)
        width, height = min(1180, self.winfo_screenwidth() - 40), min(760, self.winfo_screenheight() - 80)
        self.geometry("%dx%d+%d+%d" % (width, height, (self.winfo_screenwidth() - width) // 2, 20))
        self.minsize(min(1100, width), min(660, height))
        self.user = None                                  # the logged-in user (None = nobody)
        self.report_callback_exception = self.on_error    # any unexpected error: friendly message, no traceback
        self.show_auth()

    def clear(self):
        for child in self.winfo_children():
            child.destroy()

    def show_auth(self, notice=None):
        self.clear()
        AuthScreen(self, self, notice).pack(fill="both", expand=True)

    def login(self, user):
        """Remember who is logged in (never the password hash) and show the main screen."""
        self.user = {"user_id": user["user_id"], "full_name": user["full_name"], "username": user["username"]}
        self.show_main()

    def logout(self):
        if messagebox.askyesno("Log out", "Do you want to log out?", parent=self):
            self.user = None
            self.show_auth(("info", "You have been logged out."))     # the old pages (and their data) are destroyed

    def show_main(self):
        self.clear()
        main = tk.Frame(self, bg=BG)
        main.pack(fill="both", expand=True)
        main.grid_columnconfigure(1, weight=1)
        main.grid_rowconfigure(0, weight=1)

        side = tk.Frame(main, bg=WHITE, width=190, highlightbackground=BORDER, highlightthickness=1)
        side.grid(row=0, column=0, sticky="ns")
        side.pack_propagate(False)
        text_label(side, APP_TITLE, 11, True, color=TEAL_DARK, wrap=146).pack(fill="x", padx=22, pady=(24, 20))
        self.nav = {}
        for page, label in (("dashboard", "  \u2302   Dashboard"), ("email", "  \u2709   Email Exposure"), ("username", "  @   Username Footprint")):
            button = tk.Button(side, text=label, anchor="w", relief="flat", bd=0, bg=WHITE, activebackground=TEAL_SOFT,
                               font=(FONT, 11), padx=14, pady=10, cursor="hand2", command=lambda p=page: self.open_page(p))
            button.pack(fill="x")
            self.nav[page] = button
        bottom = tk.Frame(side, bg=WHITE)
        bottom.pack(side="bottom", fill="x", padx=16, pady=18)
        text_label(bottom, self.user["full_name"], 10, True).pack(fill="x")
        text_label(bottom, "@" + self.user["username"], 9, color=MUTED).pack(fill="x", pady=(0, 10))
        ttk.Button(bottom, text="Log out", style="Light.TButton", command=self.logout).pack(fill="x")

        content = tk.Frame(main, bg=BG)
        content.grid(row=0, column=1, sticky="nsew")
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)
        self.pages = {"dashboard": DashboardPage(content, self), "email": EmailPage(content, self),
                      "username": UsernamePage(content, self)}
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")
        self.open_page("dashboard")

    def open_page(self, name):
        self.pages[name].tkraise()
        for key, button in self.nav.items():
            button.config(bg=TEAL_SOFT if key == name else WHITE, fg=TEAL_DARK if key == name else TEXT)
        self.pages[name].refresh()

    def on_error(self, error_type, error, trace):
        print("Error:", error_type.__name__, error, file=sys.stderr)
        messagebox.showerror(APP_TITLE, "Something unexpected went wrong, but the app is still running.\n\nPlease try again.")


if __name__ == "__main__":
    try:
        create_tables()                   # creates the database file the first time, keeps all data afterwards
    except sqlite3.Error:
        sys.exit("The app could not open its database file (digital_footprint.db). Check that the folder containing this file is writable.")
    App().mainloop()
