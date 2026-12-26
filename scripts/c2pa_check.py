#!/usr/bin/env python3
# cti-expert skill — C2PA / Content Credentials reader (local exiftool, nothing uploaded).
"""c2pa_check.py — what does this image or video CLAIM about its own origin?

C2PA "Content Credentials" are a signed manifest embedded in the file (JUMBF boxes): which tool
made or edited it, which actions it records (created, edited, ...), whether it declares
generative-AI involvement (IPTC digitalSourceType trainedAlgorithmicMedia and relatives), and who
signed the manifest and when. The local `exiftool` extracts the raw manifest store (JPEG APP11,
PNG caBX, MP4/MOV uuid box, WebP/RIFF chunk); this module walks the boxes and decodes them. No
file leaves the machine.

Three answers, kept apart:
  present      a C2PA manifest store was found and read. Everything in it is CLAIMED: the
               signature is NOT cryptographically validated here. When a `c2patool` binary is on
               PATH it is run to validate, and the output names it; otherwise it says not verified.
  absent       the file was read and holds no C2PA manifest. Absence is evidence of nothing:
               most platforms and messengers strip it on upload, and most cameras never add it.
  unreadable   the file could not be read, the manifest could not be parsed, or exiftool is not
               installed — a collection limitation, never "absent".

An IPTC DigitalSourceType written in plain XMP (outside C2PA) is reported too, as an unsigned claim.
Vocabulary and timeouts: references/c2pa_reading.json.

Usage:
  c2pa_check.py photo.jpg
  c2pa_check.py a.jpg b.mp4 --pretty
"""
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
import argparse
import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cti_refs import load_ref  # noqa: E402 — scripts/references/*.json (RULE 3)

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

_FALLBACK = {"ai_source_types": ["trainedAlgorithmicMedia", "compositeWithTrainedAlgorithmicMedia"],
             "synthetic_source_types": ["algorithmicMedia", "compositeSynthetic"],
             "tools": {"exiftool_timeout_seconds": 60, "c2patool_timeout_seconds": 60}}
REF = load_ref("c2pa_reading.json", _FALLBACK)
AI_TYPES = set(REF["ai_source_types"])
SYNTHETIC_TYPES = set(REF["synthetic_source_types"])

NOT_VALIDATED = ("The signature was NOT cryptographically validated: signer, time and every "
                 "assertion are what the file claims. Install c2patool to validate.")
ABSENT_NOTE = ("No Content Credentials. Absence is evidence of nothing: platforms and messengers "
               "strip C2PA on upload and most capture devices never add it.")
CLAIMED_NOTE = ("Everything read from the manifest is a claim by whoever signed it; a valid "
                "signature proves who signed, not that the content is true.")


# ── CBOR (RFC 8949), the subset C2PA uses; bounded for hostile input ──────────────────────
class _Bad(ValueError):
    pass


def _cbor(b, i, depth=0):
    if depth > 48:
        raise _Bad("CBOR nested too deep")
    if i >= len(b):
        raise _Bad("CBOR truncated")
    mt, ai = b[i] >> 5, b[i] & 31
    i += 1
    if mt == 7:
        simple = {20: False, 21: True, 22: None, 23: None}
        if ai in simple:
            return simple[ai], i
        if ai in (25, 26, 27):
            n, fmt = {25: (2, ">e"), 26: (4, ">f"), 27: (8, ">d")}[ai]
            if i + n > len(b):
                raise _Bad("CBOR truncated")
            return struct.unpack(fmt, b[i:i + n])[0], i + n
        if ai < 20:
            return ai, i
        if ai == 24 and i < len(b):
            return b[i], i + 1
        raise _Bad("CBOR bad simple value")
    if ai < 24:
        n = ai
    elif ai <= 27:
        w = 1 << (ai - 24)
        if i + w > len(b):
            raise _Bad("CBOR truncated")
        n, i = int.from_bytes(b[i:i + w], "big"), i + w
    elif ai == 31 and mt in (2, 3, 4, 5):
        return _cbor_indefinite(b, i, mt, depth)
    else:
        raise _Bad("CBOR bad length")
    if mt == 0:
        return n, i
    if mt == 1:
        return -1 - n, i
    if mt in (2, 3):
        if i + n > len(b):
            raise _Bad("CBOR truncated")
        raw = bytes(b[i:i + n])
        return (raw if mt == 2 else raw.decode("utf-8", "replace")), i + n
    if mt == 6:                                     # a tag: keep the value, drop the tag number
        return _cbor(b, i, depth + 1)
    if n > len(b) - i:
        raise _Bad("CBOR length past end")
    if mt == 4:
        out = []
        for _ in range(n):
            v, i = _cbor(b, i, depth + 1)
            out.append(v)
        return out, i
    out = {}
    for _ in range(n):
        k, i = _cbor(b, i, depth + 1)
        v, i = _cbor(b, i, depth + 1)
        out[k if isinstance(k, (str, int, float, bool, bytes)) or k is None else repr(k)] = v
    return out, i


def _cbor_indefinite(b, i, mt, depth):
    items = []
    while True:
        if i >= len(b):
            raise _Bad("CBOR truncated")
        if b[i] == 0xFF:
            i += 1
            break
        v, i = _cbor(b, i, depth + 1)
        items.append(v)
    if mt == 2:
        return b"".join(x for x in items if isinstance(x, bytes)), i
    if mt == 3:
        return "".join(x for x in items if isinstance(x, str)), i
    if mt == 4:
        return items, i
    return {items[k] if not isinstance(items[k], (list, dict)) else repr(items[k]): items[k + 1]
            for k in range(0, len(items) - 1, 2)}, i


def cbor_loads(b):
    return _cbor(b, 0)[0]


# ── JUMBF (ISO/IEC 19566-5) ──────────────────────────────────────────────────────────────
def _boxes(b, start, end):
    i = start
    while i + 8 <= end:
        lbox, tbox = struct.unpack(">I4s", b[i:i + 8])
        hdr = 8
        if lbox == 1:
            if i + 16 > end:
                raise _Bad("JUMBF truncated")
            lbox, hdr = struct.unpack(">Q", b[i + 8:i + 16])[0], 16
        elif lbox == 0:
            lbox = end - i
        if lbox < hdr or i + lbox > end:
            raise _Bad("JUMBF bad box length")
        yield tbox.decode("latin-1"), i + hdr, i + lbox
        i += lbox


def _superbox(b, s, e, depth=0):
    if depth > 16:
        raise _Bad("JUMBF nested too deep")
    kids = list(_boxes(b, s, e))
    if not kids or kids[0][0] != "jumd" or kids[0][2] - kids[0][1] < 17:
        raise _Bad("JUMBF superbox without a description box")
    _, ds, de = kids[0]
    label = None
    if b[ds + 16] & 0x02:
        z = b.find(b"\x00", ds + 17, de)
        label = bytes(b[ds + 17:z if z >= 0 else de]).decode("utf-8", "replace")
    node = {"type": bytes(b[ds:ds + 4]).decode("latin-1"), "label": label, "children": [], "content": []}
    for t, cs, ce in kids[1:]:
        if t == "jumb":
            node["children"].append(_superbox(b, cs, ce, depth + 1))
        else:
            node["content"].append((t, bytes(b[cs:ce])))
    return node


def parse_jumbf(raw):
    """Raw JUMBF bytes -> the top superbox tree. Raises _Bad on malformed data."""
    for t, s, e in _boxes(raw, 0, len(raw)):
        if t == "jumb":
            return _superbox(raw, s, e)
    raise _Bad("no JUMBF superbox")


def _decode(node):
    for t, data in node["content"]:
        if t == "cbor":
            return cbor_loads(data)
        if t == "json":
            return json.loads(data.decode("utf-8", "replace"))
    return None


def _child(node, kind):
    return next((c for c in node["children"] if c["type"] == kind), None)


# ── X.509 subject / issuer (DER), only the names a reader needs ───────────────────────────
_OIDS = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x0b": "OU", b"\x55\x04\x06": "C"}


def _der(b, i):
    if i + 2 > len(b):
        raise _Bad("DER truncated")
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if not 0 < n <= 4 or i + n > len(b):
            raise _Bad("DER bad length")
        ln, i = int.from_bytes(b[i:i + n], "big"), i + n
    if i + ln > len(b):
        raise _Bad("DER truncated")
    return tag, i, i + ln


def _der_kids(b, s, e):
    while s < e:
        t, cs, ce = _der(b, s)
        yield t, cs, ce
        s = ce


def _der_name(b, s, e):
    out = {}
    for _, rs, re_ in _der_kids(b, s, e):
        for _, as_, ae in _der_kids(b, rs, re_):
            parts = list(_der_kids(b, as_, ae))
            if len(parts) >= 2 and bytes(b[parts[0][1]:parts[0][2]]) in _OIDS:
                out.setdefault(_OIDS[bytes(b[parts[0][1]:parts[0][2]])],
                               bytes(b[parts[1][1]:parts[1][2]]).decode("utf-8", "replace"))
    return out


def cert_names(der):
    """{subject: {CN, O, ...}, issuer: {...}} of a DER certificate, or None."""
    try:
        _, s, e = _der(der, 0)
        _, s, e = next(_der_kids(der, s, e))            # tbsCertificate
        kids = list(_der_kids(der, s, e))
        if kids and kids[0][0] == 0xA0:                  # explicit version
            kids = kids[1:]
        return {"subject": _der_name(der, kids[4][1], kids[4][2]),
                "issuer": _der_name(der, kids[2][1], kids[2][2])}
    except (_Bad, IndexError, StopIteration):
        return None


_GENTIME = re.compile(rb"\x18[\x0f-\x17](\d{14}(?:\.\d{1,6})?Z)")


def _signer(cose):
    """Claimed signer and timestamp from the COSE_Sign1 claim signature."""
    out = {"name": None, "organization": None, "issuer": None, "time": None, "claimed": True}
    if not isinstance(cose, list) or len(cose) < 2:
        return out
    headers = {}
    try:
        if isinstance(cose[0], bytes) and cose[0]:
            p = cbor_loads(cose[0])
            headers.update(p if isinstance(p, dict) else {})
    except _Bad:
        pass
    if isinstance(cose[1], dict):
        headers.update(cose[1])
    chain = headers.get(33, headers.get("x5chain"))
    first = chain[0] if isinstance(chain, list) and chain else chain
    names = cert_names(first) if isinstance(first, bytes) else None
    if names:
        out.update(name=names["subject"].get("CN"), organization=names["subject"].get("O"),
                   issuer=names["issuer"].get("CN") or names["issuer"].get("O"))
    for key in ("sigTst", "sigTst2"):
        tst = headers.get(key)
        tokens = tst.get("tstTokens") if isinstance(tst, dict) else None
        for tok in tokens or []:
            val = tok.get("val") if isinstance(tok, dict) else None
            m = _GENTIME.search(val) if isinstance(val, bytes) else None
            if m:
                t = m.group(1).decode()
                out["time"] = f"{t[0:4]}-{t[4:6]}-{t[6:8]}T{t[8:10]}:{t[10:12]}:{t[12:]}"
                out["time_source"] = "RFC 3161 timestamp token in the signature (claimed)"
                return out
    return out


def _tail(uri):
    return str(uri or "").rstrip("/").rsplit("/", 1)[-1]


def _walk_source_types(obj, where, found):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "digitalSourceType" and isinstance(v, str):
                found.append((_tail(v), where))
            else:
                _walk_source_types(v, where, found)
    elif isinstance(obj, list):
        for v in obj:
            _walk_source_types(v, where, found)


def _agent(a):
    sa = a.get("softwareAgent")
    if isinstance(sa, dict):
        return " ".join(str(x) for x in (sa.get("name"), sa.get("version")) if x) or None
    return sa


def read_manifest(m):
    """One c2ma/c2um superbox -> its readable summary."""
    claim = _decode(_child(m, "c2cl") or {"content": []}) or {}
    if not isinstance(claim, dict):
        claim = {}
    store = _child(m, "c2as")
    assertions = {}
    for a in (store or {"children": []})["children"]:
        try:
            assertions[a["label"] or a["type"]] = _decode(a)
        except (_Bad, ValueError):
            assertions[a["label"] or a["type"]] = None
    gen = claim.get("claim_generator")
    info = claim.get("claim_generator_info")
    if not gen and info:
        info = info if isinstance(info, list) else [info]
        gen = "; ".join(" ".join(str(x) for x in (i.get("name"), i.get("version")) if x)
                        for i in info if isinstance(i, dict)) or None
    actions, found = [], []
    for label, val in assertions.items():
        if label.split("__")[0] in ("c2pa.actions", "c2pa.actions.v2") and isinstance(val, dict):
            for a in val.get("actions") or []:
                if isinstance(a, dict):
                    actions.append({"action": a.get("action"), "software_agent": _agent(a),
                                    "digital_source_type": a.get("digitalSourceType"),
                                    "when": a.get("when")})
        _walk_source_types(val, f"C2PA assertion {label}", found)
    sig = _child(m, "c2cs")
    try:
        cose = _decode(sig) if sig else None
    except (_Bad, ValueError):
        cose = None
    return {"label": m["label"], "claim_generator": gen, "title": claim.get("dc:title"),
            "format": claim.get("dc:format"), "actions": actions,
            "ingredients": sum(1 for k in assertions if k.startswith("c2pa.ingredient")),
            "assertion_labels": sorted(assertions), "signer": _signer(cose), "source_types": found}


# ── local tools ──────────────────────────────────────────────────────────────────────────
def _tool_version(exe, flag):
    try:
        p = subprocess.run([exe, flag], capture_output=True, text=True, timeout=20)
        text = (p.stdout or p.stderr or "").strip()
        return text.splitlines()[0] if text else None
    except (OSError, subprocess.SubprocessError):
        return None


def _exiftool_json(path, exe):
    """exiftool's record for one file (raw JUMBF as base64 + XMP DigitalSourceType), or raises."""
    p = subprocess.run([exe, "-j", "-b", "-JUMBF", "-XMP-iptcExt:DigitalSourceType", "-FileType",
                        os.path.abspath(path)], capture_output=True, text=True,
                       timeout=float(REF["tools"]["exiftool_timeout_seconds"]))
    rows = json.loads(p.stdout or "[]")
    if not rows:
        raise _Bad((p.stderr or "exiftool returned nothing").strip())
    return rows[0]


def _validate(path, exe):
    """Run c2patool -> {cryptographically_validated, validator, validation_state, failure_codes}."""
    out = {"cryptographically_validated": False,
           "validator": f"c2patool {_tool_version(exe, '--version') or ''}".strip() + f" ({exe})",
           "validation_state": None, "failure_codes": []}
    try:
        p = subprocess.run([exe, os.path.abspath(path)], capture_output=True, text=True,
                           timeout=float(REF["tools"]["c2patool_timeout_seconds"]))
        rep = json.loads(p.stdout)
        if not isinstance(rep, dict):
            raise ValueError("not a JSON object")
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        out["error"] = f"c2patool did not return a report ({type(e).__name__})"
        return out
    codes = [s.get("code") for s in rep.get("validation_status") or [] if isinstance(s, dict)]
    res = rep.get("validation_results")
    if isinstance(res, dict):
        active = res.get("activeManifest") or {}
        codes += [s.get("code") for s in active.get("failure") or [] if isinstance(s, dict)]
    state = rep.get("validation_state") or ("Invalid" if codes else "Valid")
    out.update(cryptographically_validated=True, validation_state=state, failure_codes=codes)
    return out


def inspect(path, exiftool=None, c2patool=None):
    """Read one file's Content Credentials -> dict (see the module docstring). Never raises.
    `exiftool` / `c2patool`: executable paths; None looks them up on PATH, "" means absent."""
    exiftool = shutil.which("exiftool") if exiftool is None else exiftool
    c2patool = shutil.which("c2patool") if c2patool is None else c2patool
    res = {"file": path, "status": "unreadable", "reason": None,
           "collection": {"exiftool": None, "c2patool": c2patool or None},
           "manifest_count": 0, "active_manifest": None, "manifests": [],
           "ai_generation": {"asserted": False, "source_types": [], "synthetic_other": [], "where": []},
           "signature": {"cryptographically_validated": False, "validator": None, "note": NOT_VALIDATED},
           "notes": []}
    if not exiftool:
        res["reason"] = "exiftool is not installed — a collection limitation, not 'absent'"
        return res
    res["collection"]["exiftool"] = _tool_version(exiftool, "-ver")
    if not os.path.isfile(path):
        res["reason"] = "file not found"
        return res
    try:
        rec = _exiftool_json(path, exiftool)
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        res["reason"] = f"exiftool could not read the file ({e})"
        return res
    if rec.get("Error"):
        res["reason"] = f"exiftool: {rec['Error']}"
        return res
    found = []
    xmp = rec.get("DigitalSourceType")
    if isinstance(xmp, str) and xmp:
        found.append((_tail(xmp), "XMP Iptc4xmpExt:DigitalSourceType (unsigned)"))
    raw = rec.get("JUMBF")
    store = None
    if isinstance(raw, str) and raw.startswith("base64:"):
        try:
            tree = parse_jumbf(base64.b64decode(raw[7:]))
        except (_Bad, ValueError, struct.error, IndexError) as e:
            res["reason"] = f"C2PA data present but could not be parsed ({e})"
            return res
        store = tree if tree["type"] == "c2pa" else None
        if store is None:
            res["notes"].append(f"JUMBF data present but not a C2PA manifest store ({tree['type']})")
    if store is not None:
        try:
            manifests = [read_manifest(m) for m in store["children"] if m["type"] in ("c2ma", "c2um")]
        except (_Bad, ValueError, struct.error, AttributeError, TypeError, IndexError) as e:
            res["reason"] = f"C2PA manifest could not be parsed ({e})"
            return res
        if not manifests:
            res["reason"] = "C2PA manifest store holds no manifest"
            return res
        res.update(status="present", manifest_count=len(manifests), manifests=manifests,
                   active_manifest=manifests[-1])        # C2PA: the last manifest is the active one
        found += manifests[-1]["source_types"]
        res["notes"].append(CLAIMED_NOTE)
        if c2patool:
            sig = _validate(path, c2patool)
            sig["note"] = ("validated by " + sig["validator"] + f": {sig['validation_state']}"
                           if sig["cryptographically_validated"] else NOT_VALIDATED)
            res["signature"] = sig
    else:
        res["status"] = "absent"
        res["notes"].append(ABSENT_NOTE)
        res["signature"] = {"cryptographically_validated": False, "validator": None,
                            "note": "no manifest, nothing to validate"}
    ai = res["ai_generation"]
    for code, where in found:
        if code in AI_TYPES:
            ai["source_types"].append(code)
            ai["where"].append(where)
        elif code in SYNTHETIC_TYPES:
            ai["synthetic_other"].append(code)
            ai["where"].append(where)
    ai["asserted"] = bool(ai["source_types"])
    if ai["asserted"]:
        res["notes"].append("The file DECLARES generative-AI involvement; a declaration can be "
                            "added or removed by anyone who re-signs or strips the file.")
    return res


def main():
    ap = argparse.ArgumentParser(description="Read C2PA / Content Credentials locally (exiftool).")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--pretty", action="store_true")
    a = ap.parse_args()
    results = [inspect(f) for f in a.files]
    for r in results:
        am = r["active_manifest"] or {}
        line = f"{r['file']}: {r['status']}"
        if r["status"] == "present":
            line += (f" — generator {am.get('claim_generator')!r}, signer "
                     f"{am['signer'].get('name')!r} (claimed), AI declared: "
                     f"{r['ai_generation']['asserted']}; {r['signature']['note']}")
        elif r["reason"]:
            line += f" — {r['reason']}"
        print(line, file=sys.stderr)
    out = results[0] if len(results) == 1 else results
    print(json.dumps(out, indent=2 if a.pretty else None, ensure_ascii=False, default=str))
    return 0 if all(r["status"] != "unreadable" for r in results) else 3


if __name__ == "__main__":
    sys.exit(main())
