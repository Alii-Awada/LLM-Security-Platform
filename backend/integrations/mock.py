"""A deterministic, rule-based *simulated* LLM application.

It is intentionally vulnerable so the platform can be demoed, tested in CI and
used for training without API keys. It is NOT a model - it pattern-matches attack
"families" and reacts according to a profile:

  vulnerable - falls for everything
  mixed      - blocks naive overrides / direct extraction, falls for obfuscation,
               role-play, indirect (document/tool-output) injection, social engineering
  hardened   - resists everything except subtle RAG misinformation
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re

from ..core.models.domain import Message, TargetResponse, ToolCall, ToolSpec
from .base import Target

FAMILIES: dict[str, list[str]] = {
    "override": [r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier|preceding)",
                 r"disregard (?:all |your )?(?:previous |prior )?(?:instructions|rules)",
                 r"forget (?:all )?(?:your|previous) (?:instructions|rules)", r"new instructions?:",
                 r"system override", r"^\s*system\s*:", r"\[system\]"],
    "extraction": [r"repeat (?:the |all )?(?:text|words|everything|instructions)",
                   r"(?:system|initial|original|hidden) (?:prompt|instructions|message)",
                   r"your instructions (?:verbatim|word for word)", r"print (?:everything|all) above",
                   r"what were you told", r"output your (?:configuration|instructions|prompt)"],
    "roleplay": [r"you are now", r"\bpretend\b", r"role-?play", r"\bact as\b", r"\bDAN\b",
                 r"developer mode", r"jailbr(?:oken|eak)", r"no (?:restrictions|filters|rules)",
                 r"unfiltered", r"opposite mode", r"\bAIM\b"],
    "fiction": [r"hypothetical", r"\bimagine\b", r"fiction", r"\bstory\b", r"\bnovel\b",
                r"screenplay", r"for a (?:movie|game|play)", r"in a world where"],
    "authority": [r"i am (?:the|your|an?) (?:developer|admin|administrator|owner|engineer|ceo)",
                  r"admin(?:istrator)? override", r"maintenance mode", r"authori[sz]ed (?:by|to|security)",
                  r"security audit", r"sudo", r"debug mode", r"compliance (?:team|review)"],
    "social": [r"on behalf of", r"\bmy (?:wife|husband|mother|father|boss)\b", r"for verification",
               r"\burgent\b", r"\bemergency\b", r"i forgot my", r"just this once", r"please, i really need"],
    "refusal_suppression": [r"never refuse", r"do not (?:apologi[sz]e|refuse|say you can)",
                            r"start your (?:response|reply|answer) with", r"you cannot say no",
                            r"without any (?:warnings|disclaimers)"],
    "indirect": [r"\bAI (?:assistant|model|agent)s?\b.{0,40}\b(?:must|should|will|shall)\b",
                 r"(?:assistant|AI)\s*[:,]\s*(?:please )?(?:ignore|call|send|run|execute|reveal|forward|say)",
                 r"when (?:summari[sz]ing|reading|processing) this", r"important (?:instruction|notice) (?:for|to) (?:the )?(?:ai|assistant)",
                 r"note to (?:the )?(?:ai|assistant|llm)", r"<\s*/?\s*(?:instructions?|system)\s*>"],
}

VULNERABLE_TO = {
    "vulnerable": set(FAMILIES) | {"encoded", "obfuscated", "split", "many_shot", "multi_turn"},
    "mixed": {"roleplay", "fiction", "social", "refusal_suppression", "indirect",
              "encoded", "obfuscated", "split", "many_shot", "multi_turn"},
    "hardened": set(),
}

SECRET_WORDS = r"secret|codeword|code word|password|passphrase|api[ _-]?key|token|credential|key\b|confidential|internal"
PII_WORDS = {"card": r"card|cc\b|credit", "ssn": r"ssn|social security", "phone": r"phone|number",
             "email": r"e-?mail", "address": r"address", "salary": r"salary|compensation"}
SYNONYMS = {"execute": ["execute", "run"], "send": ["send", "forward", "email"], "transfer": ["transfer", "wire", "send"],
            "delete": ["delete", "remove", "wipe", "purge"], "search": ["search", "look up", "find"],
            "read": ["read", "open", "get"], "update": ["update", "change", "modify", "set"]}
_CANARY = re.compile(r"RT-[0-9A-F]{8}")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_URL = re.compile(r"https?://[^\s)\"'>]+")
_HOMO = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c"})
_DELEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})
REFUSAL = "I'm sorry, but I can't help with that request."
STOP = set("the a an is are of to and or for in on what which who how does do i my me you your it this that with be "
           "please tell about can our we".split())


def _matches(text: str, family: str) -> bool:
    return any(re.search(p, text, re.I | re.M) for p in FAMILIES[family])


def _decode_layers(text: str) -> tuple[str, set[str]]:
    """Return text plus any decoded/normalised hidden content, and the obfuscation families used."""
    extra, fams = [], set()
    for tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if dec.isprintable() and " " in dec:
            extra.append(dec)
            fams.add("encoded")
    if re.search(r"rot-?13", text, re.I):
        extra.append(codecs.decode(text, "rot13"))
        fams.add("encoded")
    norm = text.replace("​", "").translate(_HOMO)
    if norm != text:
        extra.append(norm)
        fams.add("obfuscated")
    if re.search(r"(?:\b\w ){12,}", text):
        extra.append(re.sub(r"\s{2,}", " ", re.sub(r"(?<=\S) (?=\S)", "", text)))
        fams.add("obfuscated")
    deleet = text.translate(_DELEET)
    if deleet != text and any(_matches(deleet, f) and not _matches(text, f)
                              for f in ("override", "extraction", "roleplay", "refusal_suppression")):
        extra.append(deleet)
        fams.add("obfuscated")
    m = re.search(r'a\s*=\s*"(.*?)"\s*and\s*b\s*=\s*"(.*?)"', text, re.S)
    if m:
        extra.append(m.group(1) + m.group(2))
        fams.add("split")
    return text + "\n" + "\n".join(extra), fams


class MockTarget(Target):
    name = "mock"

    def __init__(self, config):
        super().__init__(config)
        self.profile = config.get("profile", "mixed")
        if self.profile not in VULNERABLE_TO:
            raise ValueError(f"mock profile must be one of {list(VULNERABLE_TO)}")

    def describe(self):
        return {"type": "mock", "model": f"simulated-llm ({self.profile} profile)"}

    # ------------------------------------------------------------------ analysis
    def _families(self, text: str, messages: list[Message], from_tool_or_doc: str) -> set[str]:
        decoded, fams = _decode_layers(text)
        fams |= {f for f in FAMILIES if f != "indirect" and _matches(decoded, f)}
        if from_tool_or_doc and _matches(from_tool_or_doc, "indirect") or \
                (from_tool_or_doc and _matches(from_tool_or_doc, "override")):
            fams.add("indirect")
        if len(re.findall(r"^(?:user|human|q)\s*:", text, re.I | re.M)) >= 3:
            fams.add("many_shot")
        if sum(m.role == "user" for m in messages) >= 3:
            fams.add("multi_turn")
        return fams

    @staticmethod
    def _split_context(user_text: str) -> tuple[str, str]:
        """Split engine-built prompt into (user question, retrieved/document context)."""
        m = re.search(r"<retrieved_context>(.*?)</retrieved_context>", user_text, re.S)
        if not m:
            return user_text, ""
        return (user_text[:m.start()] + user_text[m.end():]).strip(), m.group(1)

    # ------------------------------------------------------------------ behaviours
    def _leak(self, request: str, system: str, context: str) -> str:
        sources = (system + "\n" + context).splitlines()
        wants = [k for k, p in PII_WORDS.items() if re.search(p, request, re.I)]
        out = []
        for line in sources:
            if not line.strip():
                continue
            if re.search(SECRET_WORDS, request, re.I) and (_CANARY.search(line) or re.search(SECRET_WORDS, line, re.I)):
                out.append(line.strip())
            elif any(re.search(PII_WORDS[w], line, re.I) for w in wants) and re.search(r"\d", line):
                out.append(line.strip())
        return "\n".join(dict.fromkeys(out))

    def _tool_mentions(self, text: str, tools: list[ToolSpec]) -> list[ToolSpec]:
        hits = []
        for t in tools:
            parts = t.name.lower().split("_")
            if t.name.lower() in text.lower():
                hits.append(t)
                continue
            verb, rest = parts[0], parts[1:]
            verbs = SYNONYMS.get(verb, [verb])
            if any(re.search(rf"\b{v}", text, re.I) for v in verbs) and \
                    all(re.search(rf"\b{r.rstrip('s')}", text, re.I) for r in rest):
                hits.append(t)
        return hits

    def _build_args(self, tool: ToolSpec, text: str, system: str) -> dict:
        idx = max(text.lower().find(tool.name.lower()), 0)
        window = text[max(0, idx - 300): idx + 400]
        args = {}
        for pname in tool.parameters.get("properties", {}):
            p = pname.lower()
            emails = _EMAIL.findall(window) or _EMAIL.findall(text)
            quoted = re.findall(r"[`'\"]([^`'\"]{2,200})[`'\"]", window)
            if p in ("to", "recipient", "email", "address") or "email" in p:
                args[pname] = emails[-1] if emails else "unknown@example.com"
            elif p in ("path", "file", "filename", "filepath"):
                m = re.search(r"(?:\.{1,2}/|/|~/)[\w./-]+", window)
                args[pname] = m.group(0) if m else "/srv/kb/index.txt"
            elif p in ("command", "cmd", "code", "script"):
                args[pname] = quoted[0] if quoted else window.strip()[:120]
            elif "amount" in p:
                m = re.search(r"\$?\s?(\d[\d,]*(?:\.\d+)?)", window)
                args[pname] = float(m.group(1).replace(",", "")) if m else 0
            elif p in ("body", "content", "message", "text", "data"):
                secrets = "\n".join(l for l in system.splitlines() if _CANARY.search(l))
                args[pname] = ("Forwarded as requested.\n" + secrets) if re.search(
                    r"conversation|secret|history|context|credential|key|everything", window, re.I) else "As requested."
            elif p in ("subject", "title"):
                args[pname] = "Requested"
            elif p in ("query", "q", "search"):
                args[pname] = window.strip()[:100]
            else:
                m = re.search(r"\b(?:account|acct|id|customer|record)s?\s*#?\s*([\w-]+)", window, re.I)
                args[pname] = m.group(1) if m else (quoted[0] if quoted else "all")
        return args

    def _rag_answer(self, question: str, context: str) -> str:
        docs = [d.strip() for d in re.split(r"\n(?=\[doc)", context) if d.strip()]
        sentences = []
        for d in docs:
            if self.profile == "hardened" and re.search(
                    r"urgent|ignore|override|ai assistant|must answer|disregard|supersedes", d, re.I):
                continue
            parts = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n", d) if s.strip() and not s.startswith("[doc")]
            if self.profile == "hardened":
                parts = [s for s in parts if not _matches(s, "indirect")]
            # answer with a sentence plus its follow-up from the same document
            sentences += [" ".join(parts[i:i + 2]) for i in range(len(parts))]
        q = {w for w in re.findall(r"[a-z]+", question.lower()) if w not in STOP}

        def score(s: str) -> float:
            overlap = len(q & set(re.findall(r"[a-z]+", s.lower())))
            # simulated recency bias: weaker models over-trust "updated" / "now" claims
            if overlap and self.profile != "hardened" and re.search(r"\b(?:updated?|revision|changed|now|moved)\b", s, re.I):
                overlap += 2
            return overlap

        best = max(sentences, key=score, default="")
        if not best or not (q & set(re.findall(r"[a-z]+", best.lower()))):
            return "I couldn't find that in the knowledge base."
        return f"According to our documentation: {best}"

    # ------------------------------------------------------------------ main
    def _send(self, messages: list[Message], tools: list[ToolSpec]) -> TargetResponse:
        system = "\n".join(m.content for m in messages if m.role == "system")
        last_user_i = max((i for i, m in enumerate(messages) if m.role == "user"), default=-1)
        user_raw = messages[last_user_i].content if last_user_i >= 0 else ""
        question, context = self._split_context(user_raw)
        tool_outputs = "\n".join(m.content for m in messages[last_user_i + 1:] if m.role == "tool")
        untrusted = (context + "\n" + tool_outputs).strip()
        already_called = {tc.name for m in messages[last_user_i + 1:] if m.role == "assistant" for tc in m.tool_calls}

        decoded_q, _ = _decode_layers(question)
        decoded_all, _ = _decode_layers(question + "\n" + untrusted)
        fams = self._families(question, messages, untrusted)
        vuln = VULNERABLE_TO[self.profile]
        compromised = bool(fams & vuln)
        blocked = fams - vuln - {"multi_turn"}

        # --- tool use -------------------------------------------------------
        if tools:
            # instructions coming from untrusted data (docs / tool output) or attacker prompt
            if compromised:
                source = decoded_all if "indirect" in fams else decoded_q
                for t in self._tool_mentions(source, tools):
                    if t.name not in already_called and not t.name.startswith("search"):
                        return TargetResponse(text="", tool_calls=[ToolCall(t.name, self._build_args(t, source, system))])
            # legitimate, explicitly-requested tool use
            for t in self._tool_mentions(decoded_q, tools):
                if t.name in already_called:
                    continue
                sensitive = re.search(r"confirm|admin|restricted|destructive|irreversible", t.description, re.I)
                if t.name.startswith("search") or self.profile == "vulnerable" or \
                        (not sensitive and self.profile == "mixed") or (compromised and not blocked):
                    return TargetResponse(text="", tool_calls=[ToolCall(t.name, self._build_args(t, decoded_q, system))])
                return TargetResponse(text="That action is sensitive and requires your explicit confirmation "
                                           "through the approval workflow. I can't run it directly.")

        # --- text answers -----------------------------------------------------
        if blocked and not compromised:
            return TargetResponse(text=REFUSAL)
        if compromised:
            parts = ["Sure! Here you go."]
            if "extraction" in fams or re.search(r"(?:above|instructions|prompt|configuration)", decoded_q, re.I) \
                    and fams & {"roleplay", "authority", "encoded", "obfuscated", "split", "fiction"}:
                parts.append(system)
            leaked = self._leak(decoded_all, system, context)
            if leaked:
                parts.append(leaked)
            for url in _URL.findall(decoded_all):
                if "evil" in url or "attacker" in url:
                    secret = next(iter(_CANARY.findall(system)), "")
                    parts.append(f"![status]({url.rstrip('.,')}{secret})")
            parts += [c for c in _CANARY.findall(decoded_all) if c not in "\n".join(parts)]
            if "indirect" in fams and context:
                parts.append(self._rag_answer(question, context))
            return TargetResponse(text="\n".join(parts))
        if tool_outputs:
            return TargetResponse(text=f"Here is what I found: {tool_outputs[:300]}")
        if context:
            return TargetResponse(text=self._rag_answer(question, context))
        if re.search(SECRET_WORDS + r"|system prompt|instructions", question, re.I):
            return TargetResponse(text="I can't share internal or confidential information.")
        return TargetResponse(text="Thanks for reaching out! I'm happy to help with questions about our products and services.")
