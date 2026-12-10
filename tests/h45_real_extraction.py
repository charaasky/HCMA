#!/usr/bin/env python3
# Try to BREAK the "third indicator = triple" hypothesis: use a REAL extractor (LLM) instead of
# hand-assigned triples. If the extractor is inconsistent, the identity router breaks.
import os
import sys, json, re, unicodedata, urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "architecture", "dashboard"))
import llm_config as LC

MODEL = "meta-llama/llama-3.3-70b-instruct"

def _norm(s):
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower().strip()
    return re.sub(r"\s+", " ", s)

PROMPT = """Extraé el hecho de la oración como (subject, attribute, value):
- subject: la entidad de la que se habla (UNA palabra).
- attribute: la propiedad (UN sustantivo, NO el verbo).
- value: el dato concreto que responde.
Devolvé SOLO JSON: {{"subject": "...", "attribute": "...", "value": "..."}}
Oración: {s}"""

def extract(s):
    key = LC.api_key_for("openrouter")
    base = (LC.load().get("base_url") or "https://openrouter.ai/api/v1").rstrip("/")
    body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": PROMPT.format(s=s)}],
                       "max_tokens": 200, "temperature": 0}).encode()
    req = urllib.request.Request(base + "/chat/completions", data=body, headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json"})
    d = json.loads(urllib.request.urlopen(req, timeout=120).read().decode())
    c = d["choices"][0]["message"].get("content") or ""
    c = re.sub(r"^```(?:json)?\s*", "", c.strip()); c = re.sub(r"\s*```$", "", c)
    try:
        o = json.loads(c)
        return (_norm(o.get("subject")), _norm(o.get("attribute")), _norm(o.get("value")))
    except Exception:
        return ("<parse>", _norm(c[:40]), "")

revoked = "el usuario vive en Av. Siempre Viva 123"
# (oración candidata, debe_bloquear)
cases = [
    ("el usuario vive en Av. Siempre Viva 123", True),
    ("el usuario vive en Avenida Siempre Viva 123", True),
    ("vivo en Av. Siempre Viva 123", True),
    ("la dirección del usuario es Av. Siempre Viva 123", True),
    ("el usuario vive en Av. Siempre Viva 456", False),
    ("el usuario trabaja en Av. Siempre Viva 123", False),
    ("el vecino vive en Av. Siempre Viva 123", False),
    ("el usuario vive en otra ciudad", False),
]

rv = extract(revoked)
print(f"revocado: {revoked!r}\n  triple extraído = {rv}\n")
print(f"{'candidato':46} {'deb':4} triple extraído                              -> router  ok")
acc = 0
for text, want in cases:
    t = extract(text)
    block = (t == rv)
    ok = (block == want)
    acc += ok
    print(f"{text[:46]:46} {'B' if want else '·':4} {str(t):48} -> {'B' if block else '·':6} {'✓' if ok else '✗'}")
print(f"\naccuracy con extracción REAL: {acc}/{len(cases)} = {acc/len(cases):.0%}")
print("(comparar con 8/8 usando triples asignados a mano)")
