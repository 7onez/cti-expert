#!/usr/bin/env python3
"""
en_captcha.py — get past a CAPTCHA inside a CONFIRMED engagement, or say that a person is needed.

SCOPE
-----
Called only by en_engage, after its gate (explicit confirmation, synthetic persona, research egress)
and after en_engage.automation_scope() accepted the host. Nothing else imports it: passive collection
(registries, search engines, archives) still never solves a CAPTCHA.

WHAT IT TRIES, IN ORDER
-----------------------
  1. passive   wait for the widget to issue its token by itself (Turnstile and invisible reCAPTCHA
               usually do in a real browser);
  2. checkbox  click the widget's "I'm not a robot" box once and wait again;
  3. text      an image of letters, digits or a small sum: read it locally with tesseract. It is
               typed only when most of several differently thresholded readings agree; otherwise the
               image is refreshed, a bounded number of times.

Picture grids, sliders and puzzles are NOT attempted and no solving service is used: the outcome is
`needs_human` and en_engage asks the analyst.

`solve(tab)` never raises and returns {"status", "provider", "method", "why"} where status is
  none         no challenge on the page
  solved       a token was issued, or the text answer was typed (the site judges it on submit)
  needs_human  a challenge is there and automation could not clear it

DATA: references/engage.json -> captcha_automation.
"""
from __future__ import annotations

import base64
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from en_refs import load_ref, ref_path  # noqa: E402

# Conservative minimum: without the data file nothing is automated.
_FALLBACK = {"captcha_automation": {"enabled": False, "passive_wait_s": 0, "after_click_wait_s": 0,
                                    "text_refreshes": 0, "min_token_chars": 20,
                                    "providers": {}, "text_input_tokens": ["captcha"],
                                    "text_image_tokens": ["captcha"]}}
CFG = load_ref(ref_path(__file__, "engage.json"), _FALLBACK)["captcha_automation"]

_SUM = re.compile(r"^\s*(\d{1,3})\s*([+\-xX*×])\s*(\d{1,3})\s*=?\s*\??\s*$")


def enabled() -> bool:
    return bool(CFG.get("enabled"))


# ------------------------------------------------------------------ token widgets
def _widgets_js() -> str:
    provs = {k: {"frame": v.get("frame", ""), "token": v.get("token", ""), "puzzle": v.get("puzzle", "")}
             for k, v in (CFG.get("providers") or {}).items() if isinstance(v, dict)}
    return (
        "(()=>{const P=" + json.dumps(provs) + ",N=" + str(int(CFG.get("min_token_chars") or 20)) + ";"
        "const vis=e=>{const r=e.getBoundingClientRect(),s=getComputedStyle(e);"
        "return r.width>30&&r.height>30&&r.bottom>0&&s.visibility!=='hidden'&&s.display!=='none'};"
        "const q=s=>{try{return s?[...document.querySelectorAll(s)]:[]}catch(e){return []}};"
        "const out={};for(const k in P){const f=q(P[k].frame).filter(vis),t=q(P[k].token);"
        "if(!f.length&&!t.length)continue;"
        "out[k]={shown:f.length>0,token:t.some(e=>(e.value||'').length>=N),"
        "puzzle:q(P[k].puzzle).some(e=>vis(e)&&e.getBoundingClientRect().height>150)}}"
        "return JSON.stringify(out)})()")


def widgets(tab) -> dict:
    """{provider: {shown, token, puzzle}} for the token widgets on the page now."""
    try:
        got = json.loads(tab.evaluate(_widgets_js()) or "{}")
        return got if isinstance(got, dict) else {}
    except Exception:  # noqa: BLE001 — a page mid-navigation: read as "nothing seen"
        return {}


def _pending(state: dict):
    """The visible widget that has not issued its token, or None."""
    return next((k for k, v in state.items() if v.get("shown") and not v.get("token")), None)


def _wait_token(tab, seconds: float) -> dict:
    deadline = time.monotonic() + float(seconds or 0)
    while True:
        state = widgets(tab)
        prov = _pending(state)
        if not prov or state[prov].get("puzzle") or time.monotonic() >= deadline:
            return state
        time.sleep(1.0)


def _solve_widget(tab) -> dict:
    state = widgets(tab)
    if not state:
        return {"status": "none"}
    prov = _pending(state)
    if not prov:
        done = next((k for k, v in state.items() if v.get("token")), None)
        return ({"status": "solved", "provider": done, "method": "passive"} if done
                else {"status": "none"})               # invisible widget: it runs on submit
    state = _wait_token(tab, CFG.get("passive_wait_s"))
    if not _pending(state):
        return {"status": "solved", "provider": prov, "method": "passive"}
    if not (state.get(prov) or {}).get("puzzle"):
        for sel in (CFG["providers"][prov].get("checkbox") or []):
            try:
                tab.click(sel)
            except Exception:  # noqa: BLE001 — selector absent in this widget version: try the next
                continue
            state = _wait_token(tab, CFG.get("after_click_wait_s"))
            break
        if not _pending(state):
            return {"status": "solved", "provider": prov, "method": "checkbox"}
    why = ("it asked for a picture puzzle" if (state.get(prov) or {}).get("puzzle")
           else "it did not clear on its own or after the checkbox")
    return {"status": "needs_human", "provider": prov, "why": why}


# ------------------------------------------------------------------ text in an image
def _text_js(threshold: int) -> str:
    """Locate the answer box and its image; return {input, image} with the image upscaled and
    thresholded as a PNG data URL (null when the browser refuses to export it)."""
    return (
        "(()=>{const T=" + json.dumps(CFG.get("text_input_tokens") or []) + ",I="
        + json.dumps(CFG.get("text_image_tokens") or []) + ";"
        "const hay=e=>['name','id','placeholder','class','src','alt','aria-label'].map(a=>e.getAttribute(a)||'')"
        ".join(' ').toLowerCase();const has=(e,L)=>{const h=hay(e);return L.some(t=>h.includes(t))};"
        "const box=[...document.querySelectorAll('input')].find(e=>['text','tel','number',''].includes(e.type||'')"
        "&&e.offsetParent&&has(e,T)&&!/response/.test(hay(e)));if(!box)return JSON.stringify({});"
        "const ok=e=>{const r=e.getBoundingClientRect();return r.width>=40&&r.width<=420&&r.height>=16&&r.height<=200};"
        "let img=null,p=box;for(let i=0;i<4&&p&&!img;i++){p=p.parentElement;if(!p)break;"
        "const c=[...p.querySelectorAll('img,canvas')].filter(ok);img=c.find(e=>has(e,I))||(c.length===1?c[0]:null)}"
        "if(!img)return JSON.stringify({});"
        "box.setAttribute('data-cti-captcha','box');img.setAttribute('data-cti-captcha','img');"
        "let data=null;try{const w=img.naturalWidth||img.width,h=img.naturalHeight||img.height,k=3;"
        "const c=document.createElement('canvas');c.width=w*k;c.height=h*k;const x=c.getContext('2d');"
        "x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);x.drawImage(img,0,0,c.width,c.height);"
        "const d=x.getImageData(0,0,c.width,c.height);for(let i=0;i<d.data.length;i+=4){"
        "const g=.3*d.data[i]+.59*d.data[i+1]+.11*d.data[i+2];const v=g>" + str(int(threshold)) + "?255:0;"
        "d.data[i]=d.data[i+1]=d.data[i+2]=v}x.putImageData(d,0,0);data=c.toDataURL('image/png')}catch(e){}"
        "return JSON.stringify({box:true,image:data})})()")


def read_text(png: bytes) -> str:
    """OCR one line with local tesseract; '' when it is missing or reads nothing usable."""
    exe = shutil.which("tesseract")
    if not exe or not png:
        return ""
    try:
        r = subprocess.run([exe, "stdin", "stdout", "--psm", "7", "-c",
                            "tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                            "0123456789+-x*=? "], input=png, capture_output=True, timeout=30)
        return r.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def answer_for(text: str) -> str:
    """What to type for an OCR reading: the result of a small sum, else the bare characters.
    '' when the reading is not a plausible answer."""
    m = _SUM.match(text or "")
    if m:
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a + b if op == "+" else a - b if op == "-" else a * b)
    s = re.sub(r"[^A-Za-z0-9]", "", text or "")
    return s if 3 <= len(s) <= 8 else ""


def _png(data_url) -> bytes:
    try:
        return base64.b64decode(str(data_url).split(",", 1)[1])
    except (IndexError, ValueError):
        return b""


def _solve_text(tab) -> dict:
    thresholds = [int(t) for t in (CFG.get("text_thresholds") or [120, 160])]
    need = max(2, int(CFG.get("text_agree") or len(thresholds)))
    for attempt in range(int(CFG.get("text_refreshes") or 0) + 1):
        reads = []
        for t in thresholds:
            try:
                got = json.loads(tab.evaluate(_text_js(t)) or "{}")
            except Exception:  # noqa: BLE001
                got = {}
            if not got.get("box"):
                return {"status": "none"}
            reads.append(answer_for(read_text(_png(got.get("image")))))
        answer, votes = collections.Counter(r for r in reads if r).most_common(1)[0] if any(reads) else ("", 0)
        if votes >= need:
            try:
                tab.type("[data-cti-captcha=box]", answer)
                return {"status": "solved", "provider": "image-text", "method": "ocr"}
            except Exception:  # noqa: BLE001
                break
        if attempt < int(CFG.get("text_refreshes") or 0):
            try:
                tab.click("[data-cti-captcha=img]")    # the usual "new image" gesture
            except Exception:  # noqa: BLE001
                break
            time.sleep(1.5)
    return {"status": "needs_human", "provider": "image-text", "why": "the image could not be read reliably"}


def solve(tab) -> dict:
    """Clear whatever challenge the page shows. See the module docstring for the outcomes."""
    if not enabled():
        return {"status": "needs_human", "why": "CAPTCHA automation is off"} if _pending(widgets(tab)) \
            else {"status": "none"}
    text = _solve_text(tab)
    if text["status"] == "needs_human":
        return text
    widget = _solve_widget(tab)
    return widget if widget["status"] != "none" else text
