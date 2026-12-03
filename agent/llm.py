"""Talks to Ollama (a free AI model running on your own laptop).
Uses only Python's built-in library, so nothing extra to install.
If Ollama is not running, returns None and the agent uses its backup logic."""
import json
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:3b"     # small model, works on 8 GB RAM

def ask_json(prompt, timeout=120):
    body = json.dumps({"model": MODEL, "prompt": prompt,
                       "stream": False, "format": "json"}).encode()
    req = urllib.request.Request(OLLAMA_URL, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(json.loads(r.read())["response"])
    except Exception:
        return None
