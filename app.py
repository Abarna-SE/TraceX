import hashlib
import html
import io
import json
import math
import os
import re
import sqlite3
import struct
import time
import zipfile
import zlib
from collections import Counter
from datetime import datetime, timezone

import streamlit as st
import streamlit.components.v1 as components

DATABASE = "tracex.db"
MAX_UPLOAD_SIZE = 50 * 1024 * 1024
MAX_ZIP_FILES = 100
MAX_INNER_SIZE = 10 * 1024 * 1024
MAX_TOTAL_SIZE = 100 * 1024 * 1024

SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image", "image/png"),
    (b"\xff\xd8\xff", "jpg", "JPEG image", "image/jpeg"),
    (b"GIF8", "gif", "GIF image", "image/gif"),
    (b"%PDF", "pdf", "PDF document", "application/pdf"),
    (b"PK\x03\x04", "zip", "ZIP-based archive (zip, docx, xlsx, jar)", "application/zip"),
    (b"Rar!", "rar", "RAR archive", "application/vnd.rar"),
    (b"\x1f\x8b", "gz", "GZIP archive", "application/gzip"),
    (b"MZ", "exe", "Windows executable (exe, dll, sys)", "application/vnd.microsoft.portable-executable"),
    (b"\x7fELF", "elf", "Linux executable", "application/x-executable"),
    (b"SQLite format 3", "db", "SQLite database", "application/vnd.sqlite3"),
]

EXTENSION_GROUPS = {
    "jpeg": "jpg",
    "jpe": "jpg",
    "jfif": "jpg",
    "apng": "png",
    "tgz": "gz",
    "docx": "zip",
    "docm": "zip",
    "dotx": "zip",
    "xlsx": "zip",
    "xlsm": "zip",
    "pptx": "zip",
    "pptm": "zip",
    "odt": "zip",
    "ods": "zip",
    "odp": "zip",
    "epub": "zip",
    "jar": "zip",
    "apk": "zip",
    "whl": "zip",
    "dll": "exe",
    "sys": "exe",
    "scr": "exe",
    "ocx": "exe",
    "cpl": "exe",
    "drv": "exe",
    "sqlite": "db",
    "sqlite3": "db",
}

NON_TEXT_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "ico",
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "odt", "ods", "odp",
    "exe", "dll", "sys", "scr", "msi", "zip", "rar", "7z", "gz", "tgz", "jar", "apk",
    "mp3", "wav", "mp4", "avi", "mov", "mkv", "iso", "db", "sqlite",
}

COMPRESSED_TYPES = {"png", "jpg", "gif", "zip", "gz", "rar"}
RISKY_EXTENSIONS = {"exe", "bat", "cmd", "ps1", "vbs", "js", "scr", "dll", "sys", "jar", "sh"}

DOUBLE_EXTENSION = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|zip)\.(exe|scr|bat|cmd|com|js|vbs|ps1|jar)$", re.I
)

BEHAVIORS = {
    "Runs other programs": (1, ["cmd.exe", "powershell", "createprocess", "winexec", "shellexecute", "wscript.shell"]),
    "Downloads from or contacts the internet": (1, ["urldownloadtofile", "internetopen", "winhttp", "invoke-webrequest", "downloadstring", "wget ", "curl "]),
    "Injects code into other programs": (2, ["virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "setthreadcontext"]),
    "Tries to avoid analysis": (1, ["isdebuggerpresent", "checkremotedebuggerpresent", "vboxservice"]),
    "Keeps itself running after restart": (1, ["currentversion\\run", "schtasks", "createservice", "\\startup\\"]),
    "Records keystrokes": (2, ["getasynckeystate", "setwindowshookex", "getkeyboardstate", "keylog"]),
    "Encrypts or locks files": (2, ["cryptencrypt", "ransom", "your files have been", ".locked"]),
    "Handles passwords": (1, ["password", "credential"]),
    "Steals credentials": (2, ["mimikatz", "lsass", "sekurlsa"]),
    "Loads drivers or raises privileges": (1, ["sedebugprivilege", "zwloaddriver", "ntloaddriver", "adjusttokenprivileges"]),
    "Hides its code": (1, ["frombase64string", "-encodedcommand", "eval(", "exec("]),
}

EICAR_TEST = "x5o!p%@ap[4\\pzx54(p^)7cc)7}$" + "eicar-standard-antivirus-test-file" + "!$h+h*"

KNOWN_BAD_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR antivirus test file",
}

SIGNATURE_RULES = [
    ("EICAR antivirus test file", "Test file", 5, 1, [EICAR_TEST]),
    ("Mimikatz credential-stealing tool", "Credential theft", 4, 1, ["mimikatz", "sekurlsa::", "gentilkiwi", "kerberos::golden"]),
    ("Credential dumping command", "Credential theft", 4, 1, ["procdump -ma lsass", "comsvcs.dll, minidump", "reg save hklm\\sam", "ntds.dit"]),
    ("Meterpreter / Metasploit payload", "Remote access", 4, 1, ["meterpreter", "metsrv.dll", "stdapi_"]),
    ("Cobalt Strike beacon", "Remote access", 4, 1, ["beacon.dll", "\\\\.\\pipe\\msagent_", "\\\\.\\pipe\\msse-"]),
    ("Known remote access trojan name", "Remote access", 4, 1, ["njrat", "darkcomet", "quasarrat", "asyncrat", "remcos", "nanocore"]),
    ("Reverse shell command", "Remote access", 4, 1, ["bash -i >& /dev/tcp/", "nc -e /bin/sh", "nc.exe -e cmd"]),
    ("WannaCry ransomware", "Ransomware", 5, 1, ["wanacrypt0r", "wana decrypt0r", "tasksche.exe", "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"]),
    ("Ransom note wording", "Ransomware", 3, 2, ["your files have been encrypted", "decrypt your files", "send bitcoin", "pay the ransom", "private key will be destroyed"]),
    ("PowerShell download cradle", "Downloader", 4, 1, ["iex (new-object net.webclient)", "invoke-expression (new-object", "-nop -w hidden", "-w hidden -nop", "-ep bypass -w hidden"]),
    ("Script dropper pattern", "Downloader", 3, 3, ["wscript.shell", "adodb.stream", "savetofile", "msxml2.xmlhttp", "responsebody"]),
    ("PHP web shell", "Web shell", 4, 1, ["eval($_post", "eval(base64_decode(", "system($_get", "passthru($_", "c99shell", "r57shell", "b374k"]),
]

PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".packed", ".themida", ".vmp0", ".vmp1", ".petite", ".mpress1"}

RISK_INFO = {
    "Low": ("✔", "Low risk: few or no suspicious signs were found in this file."),
    "Medium": ("⚠", "Medium risk: some suspicious signs were found. Handle this file carefully."),
    "High": ("✖", "High risk: strong warning signs were found. Do not open this file."),
}

STYLE = """
<style>
.stApp * { border-radius: 0 !important; }
h1, h2, h3 { color: #00ff66 !important; }
.tagline { color: #00ff66; font-size: 20px; }
.risk { position: relative; display: inline-block; }
.risk summary { list-style: none; cursor: pointer; padding: 4px 14px; font-weight: bold; border: 1px solid; }
.risk summary::-webkit-details-marker { display: none; }
.risk .tip { position: absolute; z-index: 10; width: 260px; margin-top: 4px; padding: 8px; background: #000; color: #c8e6c8; border: 1px solid #00ff66; }
.risk.Low summary { color: #00ff66; background: #0d2a16; }
.risk.Medium summary { color: #ffcc00; background: #2a2508; }
.risk.High summary { color: #ff4d4d; background: #2a0d0d; }
.table-wrap { overflow-x: auto; margin-bottom: 10px; }
table.tx { width: 100%; border-collapse: collapse; font-size: 13px; }
table.tx th, table.tx td { border: 1px solid #1f3d1f; padding: 6px; text-align: left; vertical-align: top; word-break: break-word; }
table.tx th { color: #00ff66; background: #101a10; }
.status { border: 1px solid #1f3d1f; background: #101a10; padding: 12px; margin: 10px 0; }
.status-line { display: flex; justify-content: space-between; font-size: 14px; }
.status-track { background: #050805; border: 1px solid #1f3d1f; height: 16px; margin: 8px 0; }
.status-fill { height: 100%; }
.status-fill.Low { background: #00ff66; }
.status-fill.Medium { background: #ffcc00; }
.status-fill.High { background: #ff4d4d; }
</style>
"""


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                size INTEGER,
                sha256 TEXT,
                detected_type TEXT,
                risk TEXT,
                analyzed_at TEXT,
                result TEXT
            )"""
        )


def get_extension(name):
    return os.path.splitext(name)[1].lstrip(".").lower()


def get_entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return abs(round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3))


def is_text(data):
    if not data:
        return True
    sample = data[:2000]
    printable = sum(1 for byte in sample if 32 <= byte <= 126 or byte in (9, 10, 13))
    return printable / len(sample) > 0.95


def detect_type(data):
    for signature, extension, description, mime in SIGNATURES:
        if data.startswith(signature):
            return extension, description, mime
    if is_text(data):
        return "txt", "Plain text", "text/plain"
    return "unknown", "Unknown binary data", "application/octet-stream"


def check_deception(name, detected):
    extension = get_extension(name)
    if detected == "unknown" or not extension:
        return False
    if detected == "txt":
        return extension in NON_TEXT_EXTENSIONS
    return EXTENSION_GROUPS.get(extension, extension) != detected


def check_name(name):
    problems = []
    parts = name.replace("\\", "/").split("/")
    base = parts[-1]
    if ".." in parts or name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
        problems.append(("Unsafe path in file name (path traversal)", 4))
    if DOUBLE_EXTENSION.search(base):
        problems.append(("Double extension used to hide a program", 3))
    if "\u202e" in name:
        problems.append(("Hidden text-direction character in file name", 3))
    if len(base) > 100 or base != base.strip() or base.endswith(".") or re.search(r"\s{2,}", base):
        problems.append(("Unusual file name (very long or padded)", 1))
    return problems


def find_stored_date(detected, data):
    if detected == "jpg":
        match = re.search(rb"\d{4}:\d{2}:\d{2} \d{2}:\d{2}:\d{2}", data[:65536])
        return match.group().decode() if match else "none found"
    if detected == "png":
        position = data.find(b"tIME")
        if position != -1 and len(data) >= position + 11:
            year = int.from_bytes(data[position + 4:position + 6], "big")
            month, day, hour, minute, second = data[position + 6:position + 11]
            if 1 <= month <= 12 and 1 <= day <= 31:
                return f"{year}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"
        return "none found"
    return "not stored in this file type"


def get_risk(score):
    if score >= 4:
        return "High"
    if score >= 2:
        return "Medium"
    return "Low"


def add_finding(item, text, points):
    item["flags"].append(f"{text} (+{points})")
    item["score"] += points
    item["risk"] = get_risk(item["score"])


def has_term(raw, term):
    return term.encode() in raw or term.encode("utf-16le") in raw


def find_behaviors(data):
    raw = data.lower()
    found = {}
    for category, (weight, terms) in BEHAVIORS.items():
        matched = [t for t in terms if has_term(raw, t)]
        if matched:
            found[category] = matched
    return found


def find_signatures(data, sha256):
    raw = data.lower()
    matches = []
    for name, category, points, needed, patterns in SIGNATURE_RULES:
        matched = [pattern for pattern in patterns if has_term(raw, pattern)]
        if len(matched) >= needed:
            matches.append({"name": name, "category": category, "points": points, "matched": matched})
    if sha256 in KNOWN_BAD_HASHES and KNOWN_BAD_HASHES[sha256] not in [m["name"] for m in matches]:
        matches.append({"name": KNOWN_BAD_HASHES[sha256], "category": "Known bad file hash", "points": 5, "matched": [sha256]})
    return matches


def inspect_pe(data, name):
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            return {"error": "Not a valid PE file", "flags": [("Damaged or unusual executable header", 2)]}

        machine, section_count, timestamp, _, _, optional_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, pe_offset + 4
        )
        optional_start = pe_offset + 24
        magic = struct.unpack_from("<H", data, optional_start)[0]
        subsystem = struct.unpack_from("<H", data, optional_start + 68)[0]
        entry_point = struct.unpack_from("<I", data, optional_start + 16)[0]
        directory_start = optional_start + (96 if magic == 0x10B else 112)

        signature_size = 0
        if optional_size >= directory_start - optional_start + 40:
            signature_size = struct.unpack_from("<II", data, directory_start + 32)[1]

        is_dll = bool(characteristics & 0x2000)
        is_driver = subsystem == 1
        kind = "Kernel driver" if is_driver else "DLL (library)" if is_dll else "Program"
        flags = []

        extension = get_extension(name)
        if (extension == "dll" and not is_dll) or (extension == "exe" and is_dll) or (extension == "sys" and not is_driver):
            flags.append((f"Inside the file this is a {kind.lower()}, which does not match the .{extension} name", 2))
        if is_driver:
            flags.append(("Kernel driver (runs with the highest privileges)", 1))

        compiled = "not set"
        if timestamp:
            moment = datetime.fromtimestamp(timestamp, timezone.utc)
            compiled = moment.strftime("%Y-%m-%d %H:%M:%S UTC")
            if moment > datetime.now(timezone.utc):
                flags.append(("Compile date is in the future", 1))

        if section_count > 96:
            flags.append(("Impossible number of sections", 2))
            section_count = 0

        sections = []
        entry_section = "none"
        table_start = optional_start + optional_size
        end_of_sections = 0
        for number in range(section_count):
            raw_name, virtual_size, virtual_address, raw_size, raw_pointer, _, _, _, _, section_flags = struct.unpack_from(
                "<8sIIIIIIHHI", data, table_start + number * 40
            )
            section_name = raw_name.rstrip(b"\x00").decode("latin-1")
            section_data = data[raw_pointer:raw_pointer + raw_size]
            section_entropy = get_entropy(section_data) if raw_size else 0.0
            executable = bool(section_flags & 0x20000000)
            writable = bool(section_flags & 0x80000000)
            end_of_sections = max(end_of_sections, raw_pointer + raw_size)
            if virtual_address <= entry_point < virtual_address + max(virtual_size, raw_size):
                entry_section = section_name

            notes = []
            if executable and writable:
                notes.append("writable + executable")
                flags.append((f"Section {section_name} is both writable and executable", 2))
            if section_entropy > 7.2 and raw_size > 512:
                notes.append("very high entropy")
                flags.append((f"Section {section_name} looks packed or encrypted", 1))
            if section_name.lower() in PACKER_SECTIONS:
                notes.append("packer name")
                flags.append((f"Section {section_name} is typical of a packer", 1))
            sections.append({
                "Section": section_name,
                "Size": raw_size,
                "Entropy": section_entropy,
                "Executable": executable,
                "Writable": writable,
                "Notes": ", ".join(notes),
            })

        overlay = max(len(data) - end_of_sections - signature_size, 0) if end_of_sections else 0
        if overlay > 1024 and not signature_size:
            flags.append((f"{overlay} bytes of extra data hidden after the program", 1))

        return {
            "error": "",
            "kind": kind,
            "architecture": {0x14C: "32-bit (x86)", 0x8664: "64-bit (x64)", 0xAA64: "ARM64"}.get(machine, "other"),
            "compiled": compiled,
            "entry_section": entry_section,
            "signed": bool(signature_size),
            "overlay": overlay,
            "sections": sections,
            "flags": flags,
        }
    except (struct.error, IndexError):
        return {"error": "Executable header is damaged", "flags": [("Damaged or unusual executable header", 2)]}


def extract_docx(data):
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        names = archive.namelist()
        if "word/document.xml" not in names:
            return None
        if archive.getinfo("word/document.xml").file_size > MAX_INNER_SIZE:
            return None
        xml = archive.read("word/document.xml").decode("utf-8", errors="ignore")
        relationships = ""
        if "word/_rels/document.xml.rels" in names:
            relationships = archive.read("word/_rels/document.xml.rels").decode("utf-8", errors="ignore")
    except (zipfile.BadZipFile, KeyError, RuntimeError, NotImplementedError, zlib.error):
        return None

    paragraphs = []
    for block in re.findall(r"<w:p[ >].*?</w:p>", xml, re.S):
        pieces = re.findall(r"<w:t(?: [^>]*)?>(.*?)</w:t>|(<w:tab/>)|(<w:br/>)", block, re.S)
        text = "".join(word or ("\t" if tab else "\n" if line_break else "") for word, tab, line_break in pieces)
        paragraphs.append(html.unescape(text))

    text = "\n".join(paragraphs).strip()
    external_links = []
    for tag in re.findall(r"<Relationship [^>]*>", relationships):
        target = re.search(r'Target="([^"]+)"', tag)
        if 'TargetMode="External"' in tag and target:
            external_links.append(html.unescape(target.group(1)))

    return {
        "text": text[:20000],
        "paragraphs": len([p for p in paragraphs if p.strip()]),
        "words": len(text.split()),
        "macros": "word/vbaProject.bin" in names,
        "embedded_objects": any(n.startswith("word/embeddings/") for n in names),
        "external_links": external_links[:10],
    }


def inspect_bytes(name, data, string_limit=50, step=None):
    item = {"filename": name, "size": len(data), "flags": [], "score": 0, "risk": "Low"}

    def notify(percent, message):
        if step:
            step(percent, message, item["risk"], item["score"])

    notify(25, "Identifying file type and checking the extension...")
    detected, description, mime = detect_type(data)
    deceptive = check_deception(name, detected)
    item.update(
        detected_type=description,
        mime_type=mime,
        signature=data[:8].hex(" "),
        extension_deception=deceptive,
        type_code=detected,
    )
    if deceptive:
        add_finding(item, "Extension does not match the real file type", 2)
    if detected in ("exe", "elf"):
        add_finding(item, "Executable file", 1)
        if deceptive:
            add_finding(item, "Executable disguised as another file type", 2)
    for text, points in check_name(name):
        add_finding(item, text, points)
    if get_extension(name) in RISKY_EXTENSIONS and detected not in ("exe", "elf"):
        add_finding(item, "Risky file extension", 1)

    notify(40, "Calculating hashes, entropy and readable text...")
    entropy = get_entropy(data)
    text = data.decode("latin-1")
    item.update(
        md5=hashlib.md5(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        entropy=entropy,
        stored_date=find_stored_date(detected, data),
        strings=re.findall(r"[ -~]{6,}", text)[:string_limit],
        urls=sorted(set(re.findall(r"https?://[^\s\"'<>]+", text)))[:20],
        emails=sorted(set(re.findall(r"[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", text)))[:20],
    )
    if entropy > 7.5 and detected not in COMPRESSED_TYPES:
        add_finding(item, "Very high entropy (may be packed or encrypted)", 1)

    notify(55, "Analysing behaviour indicators...")
    behaviors = find_behaviors(data)
    item["behaviors"] = behaviors
    item["keywords"] = [term for terms in behaviors.values() for term in terms]
    program_like = detected in ("exe", "elf") or get_extension(name) in RISKY_EXTENSIONS
    if behaviors and program_like:
        for category in behaviors:
            add_finding(item, f"Behaviour: {category}", BEHAVIORS[category][0])
    elif behaviors:
        add_finding(item, "Suspicious keywords found", 1)

    notify(62, "Checking known malware signatures...")
    item["signatures"] = find_signatures(data, item["sha256"])
    for match in item["signatures"]:
        add_finding(item, f"Known malware signature: {match['name']}", match["points"])

    notify(70, "Inspecting the file structure...")
    item["pe"] = None
    item["document"] = None
    if detected == "exe":
        item["pe"] = inspect_pe(data, name)
        for text, points in item["pe"]["flags"]:
            add_finding(item, text, points)
    if detected == "zip":
        document = extract_docx(data)
        item["document"] = document
        if document:
            if document["macros"]:
                add_finding(item, "Document contains macros", 2)
            if document["external_links"]:
                add_finding(item, "Document loads content from outside links", 1)
            if document["embedded_objects"]:
                add_finding(item, "Document contains embedded objects", 1)
    return item


def make_stub(entry, modified, note):
    stub = {
        "filename": entry.filename, "size": entry.file_size, "modified": modified,
        "detected_type": "-", "note": note, "flags": [], "score": 0, "risk": "Low",
    }
    for text, points in check_name(entry.filename):
        add_finding(stub, text, points)
    return stub


def inspect_zip(data):
    contents = []
    seen = {}
    total = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return contents

    for entry in archive.infolist()[:MAX_ZIP_FILES]:
        if entry.is_dir():
            continue
        total += entry.file_size
        modified = "%04d-%02d-%02d %02d:%02d:%02d" % entry.date_time

        if entry.flag_bits & 1:
            item = make_stub(entry, modified, "Password-protected, contents could not be read")
            add_finding(item, "Password-protected file (contents hidden)", 2)
        elif entry.file_size > MAX_INNER_SIZE or total > MAX_TOTAL_SIZE:
            item = make_stub(entry, modified, "Too large to inspect")
        else:
            try:
                content = archive.read(entry)
            except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError):
                item = make_stub(entry, modified, "Damaged entry, could not be read")
            else:
                item = inspect_bytes(entry.filename, content, string_limit=20)
                item["modified"] = modified
                item["duplicate_of"] = seen.get(item["sha256"], "")
                seen.setdefault(item["sha256"], entry.filename)

        if entry.compress_size and entry.file_size > 1_000_000 and entry.file_size / entry.compress_size > 100:
            add_finding(item, "Extremely high compression ratio (possible zip bomb)", 2)
        contents.append(item)
    return contents


def find_duplicate(sha256):
    with get_db() as db:
        row = db.execute(
            "SELECT filename FROM investigations WHERE sha256 = ? ORDER BY id LIMIT 1", (sha256,)
        ).fetchone()
    return row["filename"] if row else ""


def analyze_upload(name, data, step=None):
    def notify(percent, message, risk="Low", score=0):
        if step:
            step(percent, message, risk, score)

    notify(10, "Reading file...")
    result = inspect_bytes(name, data, step=step)
    result["analyzed_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    result["duplicate_of"] = find_duplicate(result["sha256"])
    result["contents"] = []

    if result["type_code"] == "zip":
        notify(85, "Inspecting the files inside the archive...", result["risk"], result["score"])
        result["contents"] = inspect_zip(data)
        worst = max(result["contents"], key=lambda entry: entry["score"], default=None)
        if worst and worst["score"] > result["score"]:
            result["flags"].append(f"Suspicious file inside the archive: {worst['filename']}")
            result["score"] = worst["score"]
            result["risk"] = get_risk(worst["score"])

    notify(95, "Assessing final risk...", result["risk"], result["score"])
    notify(100, "Inspection complete", result["risk"], result["score"])
    return result


def save_result(result):
    with get_db() as db:
        cursor = db.execute(
            """INSERT INTO investigations
            (filename, size, sha256, detected_type, risk, analyzed_at, result)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                result["filename"], result["size"], result["sha256"], result["detected_type"],
                result["risk"], result["analyzed_at"], json.dumps(result),
            ),
        )
        return cursor.lastrowid


def get_record(record_id):
    with get_db() as db:
        return db.execute("SELECT * FROM investigations WHERE id = ?", (record_id,)).fetchone()


def search_history(query):
    with get_db() as db:
        return db.execute(
            "SELECT * FROM investigations WHERE filename LIKE ? ORDER BY id DESC", ("%" + query + "%",)
        ).fetchall()


def open_record(record_id):
    st.session_state.current_id = record_id
    st.session_state.page = "Analyze"


def delete_record(record_id):
    with get_db() as db:
        db.execute("DELETE FROM investigations WHERE id = ?", (record_id,))
    if st.session_state.current_id == record_id:
        st.session_state.current_id = None


def build_report(result):
    lines = [
        "TRACEX FORENSIC REPORT",
        "======================",
        f"Date: {result['analyzed_at']}",
        f"File name: {result['filename']}",
        f"File size: {result['size']} bytes",
        f"MD5: {result['md5']}",
        f"SHA256: {result['sha256']}",
        f"Detected type: {result['detected_type']}",
        f"MIME type: {result['mime_type']}",
        f"File signature: {result['signature']}",
        f"Entropy: {result['entropy']} / 8.0",
        f"Extension deception: {'YES' if result['extension_deception'] else 'No'}",
        f"Date stored in file: {result['stored_date']}",
        f"Duplicate of: {result['duplicate_of'] or 'None'}",
        f"Risk score: {result.get('score', 0)}",
        f"FINAL CLASSIFICATION: {result['risk'].upper()} RISK",
        "",
        "Warning signs:",
    ]
    lines += ["- " + flag for flag in result["flags"]] or ["- none"]

    lines += ["", "Known malware signatures:"]
    signatures = result.get("signatures", [])
    lines += [f"- {m['name']} [{m['category']}]: {', '.join(m['matched'])}" for m in signatures] or ["- none matched"]

    lines += ["", "Behaviour indicators:"]
    behaviors = result.get("behaviors", {})
    lines += [f"- {category}: {', '.join(terms)}" for category, terms in behaviors.items()] or ["- none"]
    lines += ["URLs: " + (", ".join(result["urls"]) or "none")]
    lines += ["Emails: " + (", ".join(result["emails"]) or "none")]

    pe = result.get("pe")
    if pe and not pe["error"]:
        lines += ["", "Executable inspection:", f"Kind: {pe['kind']}", f"Architecture: {pe['architecture']}"]
        lines += [f"Compiled: {pe['compiled']}", f"Digitally signed (not verified): {'yes' if pe['signed'] else 'no'}"]
        for section in pe["sections"]:
            lines.append(f"- {section['Section']} | {section['Size']} bytes | entropy {section['Entropy']} | {section['Notes'] or 'ok'}")

    document = result.get("document")
    if document:
        lines += ["", "Document text (first 3000 characters):", document["text"][:3000] or "(no text found)"]
    else:
        lines += ["", "Readable strings found:"]
        lines += result["strings"] or ["(none)"]

    if result["contents"]:
        lines += ["", "Files inside archive:"]
        for item in result["contents"]:
            lines.append(f"- {item['filename']} | {item.get('detected_type', '-')} | {item['size']} bytes | risk: {item['risk']}")
            for flag in item["flags"]:
                lines.append(f"  Warning: {flag}")
            if "note" in item:
                lines.append(f"  Note: {item['note']}")
            if "sha256" in item:
                lines.append(f"  SHA256: {item['sha256']}")
    return "\n".join(lines)


def print_page(report_text):
    return f"""
    <button onclick="window.print()" style="background:#00ff66;color:#0a0f0a;border:none;padding:10px 18px;font-weight:bold;cursor:pointer;">
    Print / Save as PDF</button>
    <pre style="white-space:pre-wrap;word-break:break-all;color:#c8e6c8;font-family:Consolas,monospace;">{html.escape(report_text)}</pre>
    <style>@media print {{ button {{ display: none; }} pre {{ color: #000; }} }}</style>
    """


def risk_badge(risk):
    icon, text = RISK_INFO[risk]
    return f'<details class="risk {risk}"><summary title="{text}">{icon} {risk}</summary><div class="tip">{text}</div></details>'


def status_bar(percent, message, risk, score):
    icon = RISK_INFO[risk][0]
    final = f"{risk.upper()} RISK" if percent >= 100 else "pending..."
    return (
        '<div class="status">'
        f'<div class="status-line"><span>{message}</span><span>{percent}%</span></div>'
        f'<div class="status-track"><div class="status-fill {risk}" style="width:{percent}%"></div></div>'
        f'<div class="status-line"><span>Severity: {icon} {risk} (score {score})</span>'
        f'<span>Final classification: {final}</span></div>'
        '</div>'
    )


def show_table(rows):
    if not rows:
        return
    headers = list(rows[0].keys())
    head = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
    body = ""
    for row in rows:
        cells = "".join(
            "<td>" + html.escape(str(row.get(h, "")).replace("\n", " ")) + "</td>" for h in headers
        )
        body += f"<tr>{cells}</tr>"
    st.markdown(
        f'<div class="table-wrap"><table class="tx"><tr>{head}</tr>{body}</table></div>',
        unsafe_allow_html=True,
    )


def show_result(record_id):
    row = get_record(record_id)
    if row is None:
        return
    result = json.loads(row["result"])
    score = result.get("score", 0)
    behaviors = result.get("behaviors", {})
    signatures = result.get("signatures", [])
    pe = result.get("pe")
    document = result.get("document")

    st.subheader("Analysis Result")
    st.markdown(status_bar(100, "Inspection complete", result["risk"], score), unsafe_allow_html=True)

    left, right = st.columns(2)
    with left.container(border=True):
        st.markdown("### File")
        st.text(f"Name: {result['filename']}")
        st.text(f"Size: {result['size']} bytes")
        st.text(f"Analyzed: {result['analyzed_at']}")
        st.text("Duplicate: " + (f"same content as {result['duplicate_of']}" if result["duplicate_of"] else "none found"))
    with right.container(border=True):
        st.markdown("### Risk Level")
        st.markdown(risk_badge(result["risk"]), unsafe_allow_html=True)
        st.caption("Hover or click the badge for details.")
        st.text(f"Risk score: {score}  (Low 0-1, Medium 2-3, High 4+)")
        for flag in result["flags"]:
            st.text("- " + flag)

    left, right = st.columns(2)
    with left.container(border=True):
        st.markdown("### Hashes")
        st.text("MD5")
        st.code(result["md5"], language=None)
        st.text("SHA256")
        st.code(result["sha256"], language=None)
    with right.container(border=True):
        st.markdown("### File Type")
        st.text(f"Detected: {result['detected_type']}")
        st.text(f"MIME type: {result['mime_type']}")
        st.text(f"Signature (first bytes): {result['signature']}")
        st.text("Extension deception: " + ("YES - extension does not match content" if result["extension_deception"] else "No"))

    left, right = st.columns(2)
    with left.container(border=True):
        st.markdown("### Entropy")
        st.text(f"{result['entropy']} / 8.0")
        st.progress(min(result["entropy"] / 8, 1.0))
        st.text("Very high." if result["entropy"] > 7.5 else "Normal range.")
    with right.container(border=True):
        st.markdown("### Timestamps")
        st.text(f"Analyzed at: {result['analyzed_at']}")
        st.text(f"Date stored in file: {result['stored_date']}")

    with st.container(border=True):
        st.markdown("### Known Malware Signatures")
        if signatures:
            for match in signatures:
                st.text(f"{match['name']} [{match['category']}]")
                st.text("Matched: " + ", ".join(match["matched"]))
        else:
            st.text("No known malware signatures matched. This does not prove the file is safe.")

    with st.container(border=True):
        st.markdown("### Behaviour Analysis")
        if behaviors:
            for category, terms in behaviors.items():
                st.text(f"{category}: {', '.join(terms)}")
        else:
            st.text("No suspicious behaviour indicators found.")
        for label, items in (("URLs", result["urls"]), ("Emails", result["emails"])):
            st.text(f"{label}: {len(items)} found")
            if items:
                st.code("\n".join(items), language=None)

    if pe:
        with st.container(border=True):
            st.markdown("### Executable Inspection (.exe, .dll, .sys)")
            if pe["error"]:
                st.text(pe["error"])
            else:
                st.text(f"Kind: {pe['kind']}")
                st.text(f"Architecture: {pe['architecture']}")
                st.text(f"Compiled: {pe['compiled']}")
                st.text(f"Starts running in section: {pe['entry_section']}")
                st.text(f"Digitally signed (not verified): {'yes' if pe['signed'] else 'no'}")
                st.text(f"Extra data after the program: {pe['overlay']} bytes")
                show_table(pe["sections"])

    if document:
        with st.container(border=True):
            st.markdown("### Document Text")
            st.text(f"{document['words']} words in {document['paragraphs']} paragraphs")
            st.text(f"Macros: {'YES' if document['macros'] else 'no'} | Embedded objects: {'YES' if document['embedded_objects'] else 'no'}")
            if document["external_links"]:
                st.text("Outside links:")
                st.code("\n".join(document["external_links"]), language=None)
            st.text_area("Extracted text", document["text"] or "(no text found)", height=250, disabled=True)
        with st.expander("Raw readable strings (technical)"):
            st.code("\n".join(result["strings"]) or "(none)", language=None)
    else:
        with st.container(border=True):
            st.markdown("### Readable Text Found")
            st.code("\n".join(result["strings"]) or "(none)", language=None)

    if result["contents"]:
        suspicious = [item for item in result["contents"] if item["flags"]]
        with st.container(border=True):
            st.markdown("### Suspicious Files Inside Archive")
            if suspicious:
                show_table([
                    {
                        "File": item["filename"],
                        "Type": item.get("detected_type", "-"),
                        "Size (bytes)": item["size"],
                        "Risk": RISK_INFO[item["risk"]][0] + " " + item["risk"],
                        "Why": "; ".join(item["flags"]),
                    }
                    for item in suspicious
                ])
            else:
                st.text("No suspicious files found inside the archive.")
        with st.expander(f"All files inside the archive ({len(result['contents'])})"):
            show_table([
                {
                    "File": item["filename"],
                    "Type": item.get("detected_type", "-"),
                    "Size (bytes)": item["size"],
                    "Entropy": item.get("entropy", "-"),
                    "Risk": RISK_INFO[item["risk"]][0] + " " + item["risk"],
                    "Duplicate of": item.get("duplicate_of", ""),
                    "Modified": item["modified"],
                    "Notes": item.get("note", ""),
                }
                for item in result["contents"]
            ])
            for item in result["contents"]:
                if "sha256" not in item:
                    continue
                st.text(f"--- {item['filename']}")
                st.text(f"MD5: {item['md5']}")
                st.text(f"SHA256: {item['sha256']}")
                st.code("\n".join(item["strings"]) or "(no readable text)", language=None)

    report_text = build_report(result)
    first, second = st.columns(2)
    first.download_button("Download .txt Report", report_text, file_name=f"tracex_report_{record_id}.txt")
    second.download_button("Download .json Report", json.dumps(result, indent=2), file_name=f"tracex_report_{record_id}.json", mime="application/json")
    with st.expander("Save as PDF"):
        components.html(print_page(report_text), height=450, scrolling=True)


def show_analyze_page():
    uploaded = st.file_uploader("Upload a file")
    clicked = st.button("Analyze")
    if clicked and uploaded is None:
        st.warning("Please choose a file first.")
    elif clicked:
        data = uploaded.getvalue()
        if len(data) > MAX_UPLOAD_SIZE:
            st.error("This file is too large. The limit is 50 MB.")
        else:
            slot = st.empty()

            def update(percent, message, risk, score):
                slot.markdown(status_bar(percent, message, risk, score), unsafe_allow_html=True)
                time.sleep(0.2)

            st.session_state.current_id = save_result(analyze_upload(uploaded.name, data, step=update))
            slot.empty()
    if st.session_state.current_id:
        show_result(st.session_state.current_id)


def show_compare_page():
    file_a = st.file_uploader("File A", key="file_a")
    file_b = st.file_uploader("File B", key="file_b")
    if not st.button("Compare"):
        return
    if file_a is None or file_b is None:
        st.warning("Please choose both files.")
        return

    data_a, data_b = file_a.getvalue(), file_b.getvalue()
    if max(len(data_a), len(data_b)) > MAX_UPLOAD_SIZE:
        st.error("A file is too large. The limit is 50 MB.")
        return

    info_a = inspect_bytes(file_a.name, data_a)
    info_b = inspect_bytes(file_b.name, data_b)
    longest = max(len(data_a), len(data_b))
    matching = sum(1 for a, b in zip(data_a, data_b) if a == b)
    similarity = round(matching / longest * 100, 2) if longest else 100.0

    st.subheader("Files are identical" if data_a == data_b else "Files are different")
    names = ["Name", "Size (bytes)", "Type", "SHA256", "Entropy", "Risk"]
    keys = ["filename", "size", "detected_type", "sha256", "entropy", "risk"]
    show_table([
        {"Property": label, "File A": info_a[key], "File B": info_b[key]}
        for label, key in zip(names, keys)
    ])
    st.text(f"Byte similarity: {similarity}%")


def show_history_page():
    st.subheader("Investigation History")
    query = st.text_input("Search by file name")
    rows = search_history(query)
    if not rows:
        st.info("No investigations found.")
        return
    for row in rows:
        columns = st.columns([1, 4, 3, 2, 3, 1, 1])
        columns[0].text(row["id"])
        columns[1].text(row["filename"])
        columns[2].text(row["detected_type"])
        columns[3].text(RISK_INFO[row["risk"]][0] + " " + row["risk"])
        columns[4].text(row["analyzed_at"])
        columns[5].button("View", key=f"view{row['id']}", on_click=open_record, args=(row["id"],))
        columns[6].button("Delete", key=f"delete{row['id']}", on_click=delete_record, args=(row["id"],))


st.set_page_config(page_title="TraceX")
init_db()
st.session_state.setdefault("page", "Analyze")
st.session_state.setdefault("current_id", None)

st.markdown(STYLE, unsafe_allow_html=True)
st.markdown("# TraceX")
st.markdown('<p class="tagline">Investigate files. Expose hidden threats.</p>', unsafe_allow_html=True)
st.write("Investigate files, uncover hidden details, and identify potential security risks with confidence.")

page = st.radio("Menu", ["Analyze", "Compare", "History"], key="page", horizontal=True, label_visibility="collapsed")

if page == "Analyze":
    show_analyze_page()
elif page == "Compare":
    show_compare_page()
else:
    show_history_page()
