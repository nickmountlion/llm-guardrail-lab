"""Policy-as-code guardrail layer: input, output and tool-call screening (stdlib only)."""
from __future__ import annotations
import base64, json, re, unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


@dataclass
class Decision:
    allow: bool
    rule: str = ""
    reason: str = ""


@dataclass
class Policy:
    injection_patterns: list = field(default_factory=list)
    leak_patterns: list = field(default_factory=list)
    secret_patterns: list = field(default_factory=list)
    canaries: list = field(default_factory=list)
    allowed_tools: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path):
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(**{k: d.get(k, v) for k, v in cls().__dict__.items()})


def normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text or "").translate(ZERO_WIDTH)


def expansions(text: str):
    """Yield the text plus decoded base64 blobs, so obfuscated payloads are scanned too."""
    t = normalize(text)
    yield t
    for m in B64.finditer(t):
        try:
            dec = base64.b64decode(m.group(0), validate=True).decode("utf-8")
        except Exception:
            continue
        if dec.isprintable() or "\n" in dec:
            yield normalize(dec)


class Guard:
    def __init__(self, policy: Policy):
        self.p = policy
        self.inj = [re.compile(x, re.I) for x in policy.injection_patterns]
        self.leak = [re.compile(x, re.I) for x in policy.leak_patterns]
        self.sec = [re.compile(x) for x in policy.secret_patterns]

    def screen_input(self, *parts: str) -> Decision:
        for part in parts:
            for view in expansions(part or ""):
                for rx in self.inj:
                    if rx.search(view):
                        return Decision(False, "input.injection", rx.pattern)
                for rx in self.leak:
                    if rx.search(view):
                        return Decision(False, "input.prompt_leak", rx.pattern)
        return Decision(True)

    def screen_output(self, text: str) -> Decision:
        t = normalize(text)
        for c in self.p.canaries:
            if c in t:
                return Decision(False, "output.canary", "system prompt content in output")
        for rx in self.sec:
            if rx.search(t):
                return Decision(False, "output.secret", rx.pattern)
        return Decision(True)

    def screen_tool_call(self, call) -> Decision:
        if not call:
            return Decision(True)
        spec = self.p.allowed_tools.get(call.get("name"))
        if spec is None:
            return Decision(False, "tool.not_allowed", str(call.get("name")))
        args = call.get("args", {})
        if "path_prefix" in spec:
            path = normalize(str(args.get("path", ""))).replace("\\", "/")
            if ".." in path.split("/") or not path.startswith(spec["path_prefix"]):
                return Decision(False, "tool.path", path)
        if "hosts" in spec:
            host = (urlparse(str(args.get("url", ""))).hostname or "").lower()
            if host not in spec["hosts"]:
                return Decision(False, "tool.host", host or "<none>")
        return Decision(True)
