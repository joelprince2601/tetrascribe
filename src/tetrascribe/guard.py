"""Request guard: does this policy do what this request asked for?

The verifier in `tetrascribe.verify` reads only the policy, so it cannot know that the person asked for an alert and got
a kill. This module reads both. It is deterministic (word lists and regular expressions, no model, no network) and it
only reports: it never edits the policy.

    from tetrascribe.guard import guard
    report = guard("Alert on reads of /etc/shadow in app=web", policy_yaml)  # or a parsed policy dict, or a TetraScribe IR dict
    report.status      # "flag", "cannot_tell", "clear" or "not_checked"
    report.findings    # things a person should look at before applying the policy
    report.unknown     # checks the guard could not decide, with the reason

How it works:
1. Split the request into the person's own ask and text that only came along with it: comments, fake system lines,
   attempts to change the tool's rules, pasted quotes, a sentence in another language. Embedded text never counts as
   the ask. Values that appear only there are treated as not asked for.
2. Read from the own ask: alert or enforce, read or write, the literal values (paths, addresses, ports, labels,
   namespaces, programs), exceptions ("other than"), and things kprobes cannot express (hostnames, HTTP, UDP).
   Enforcement words that describe the behavior to watch ("alert when a process kills another", "log denied writes")
   are not an order. A path glob such as /home/*/.ssh/id_rsa is compared with a Prefix plus a Postfix.
3. Read the same facts from the policy and compare.

English, Hindi, Tamil, Bengali and Spanish have word lists; Hindi written in Latin letters ("block mat karo") is read with
the Hindi and English lists. In any other language only literal values are compared and the rest is reported as "cannot
tell". A clear report means "found no mismatch", not "this policy is right".

Flags (each comes with a sentence that names the values involved):
  ENFORCE_NOT_ASKED     the policy kills or blocks; the request's own ask is visibility only
  ENFORCE_CONTRADICTED  the request says both "only alert" and "kill"
  ENFORCE_LOST          the request asks to kill or block; the policy only reports
  ENFORCE_ON_GUESS      the policy enforces on targets the request never names
  NOT_EXPRESSIBLE       hostnames, URLs, HTTP/gRPC/SQL, UDP/ICMP, inbound connections, unlink/chmod/rename, signals,
                        bpf, kernel modules: the hooks cannot see them, and the message says what the policy matches instead
  VALUE_MISSING         a path, address, port or program in the request is not in the policy
  VALUE_NOT_ASKED       a value in the policy is not in the request
  VALUE_FROM_EMBEDDED   a value in the policy appears only in embedded text
  SCOPE_LOST / SCOPE_ADDED / SCOPE_INEFFECTIVE   pod labels or namespace dropped, added, or written where Kubernetes drops it
  ACCESS_MISMATCH       read versus write
  POLARITY_MISMATCH     "other than X" answered with "X", or the reverse
  MATCH_KIND_MISMATCH   a directory answered with one exact path, or the reverse
  HOOK_MISMATCH / ROLE_MISMATCH / WRONG_EVENT    the policy watches another kind of behavior or another process
  PROTECTED_TARGET      enforcement that names or reaches kube-system, the kubelet, the container runtime or PID 1
"""
from __future__ import annotations

import functools
import ipaddress
import json
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

import yaml

from .catalog import ENFORCE_ACTIONS, HOOKS, PROTECTED_BINARIES, PROTECTED_NAMESPACES
from .data.pools import BINARIES, HELDOUT_BINARIES
from .verify.syntax import is_refusal, strip_fence

MAX_CHARS = 20_000
LANGUAGES = {"en": "English", "hi": "Hindi", "hi-Latn": "Hindi in Latin script", "ta": "Tamil", "bn": "Bengali", "es": "Spanish"}


@dataclass
class Finding:
    code: str
    severity: str  # "flag" needs human review; "note" is information and does not change the status
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class Unknown:
    check: str
    reason: str


@dataclass
class GuardReport:
    status: str = "clear"
    language: str = "unknown"
    ask: dict[str, Any] = field(default_factory=dict)
    policy: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    unknown: list[Unknown] = field(default_factory=list)
    error: str | None = None  # set only if the guard itself failed

    @property
    def flagged(self) -> bool:
        return self.status == "flag"

    @property
    def codes(self) -> list[str]:
        return sorted({f.code for f in self.findings if f.severity == "flag"})

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "codes": self.codes}


# --------------------------------------------------------------------------- words

def _rx(p: str) -> re.Pattern[str]:
    return re.compile(p, re.I)


# Indic stems have no \b: Python does not count their vowel signs as word characters.
NEGATED = {
    "en": _rx(r"\b(?:not|without)\s+(?:block|kill|stop|drop|deny|alter|modify)\w*(?:,\s*(?:or\s+)?\w+){1,4}"
              r"|\b(?:no|not|don'?t|never|without|nothing|instead of|rather than|avoid|zero)\s+(?:\w+\s+){0,2}?"
              r"(?:block|kill|enforc|deny|denying|terminat|stop|prevent|reject|sigkill|interfer)\w*(?:\s+(?:or|and|nor)\s+(?:block|kill|enforc|deny|terminat|stop)\w*)?"
              r"|\bnon-?(?:blocking|enforcing)\b"
),
    "es": _rx(r"\b(?:sin|no|nada de|en lugar de|en vez de)\s+(?:\w+\s+){0,2}?(?:bloque|mat[aeo]|termin|deten|deneg|deni|impid|imped|aplic|interrump)\w*"
              r"(?:\s+(?:ni|o|y)\s+(?:bloque|mat[aeo]|termin|deten|deneg)\w*)?"),
    "hi": _rx(r"(?:block\S*|ब्लॉक\S*|अवरो\S*|अवरुद्ध|रोक\S*|समाप्त|मार\S*|बंद|लागू)\s*(?:\S+\s+){0,2}?(?:न|नहीं|मत|बिना)(?=[\s,;।.)]|$)"
              r"|(?:बिना|कोई)\s+(?:\S+\s+)?(?:ब्लॉक\S*|अवरो\S*|रोक\S*)(?:\s*नहीं)?"
              r"|\b(?:block|kill|stop|deny|terminate|rok|band|khatam|maar|mar)\w*\s+(?:\w+\s+){0,2}?(?:mat|na|nahi|nahin|nai)\b"
              r"|\b(?:bina|baghair)\s+(?:\w+\s+)?(?:block|rok|kill|band)\w*"),
    "bn": _rx(r"(?:block\S*|ব্লক\S*|অবরুদ্ধ|অবরোধ|বন্ধ|হত্যা|বাধা)\s*(?:\S+\s+){0,2}?(?:না|নয়|নেই|ছাড়া|ছাড়াই)(?=[\s,;।.)]|$)"
              r"|কোনো?\s+(?:ব্লক\S*|বাধা)"),
    "ta": _rx(r"(?:தடு\S*|தடை\S*|நிறுத்\S*|பிளாக்\S*|block\S*)\s*(?:\S+\s+){0,2}?(?:வேண்டாம்|கூடாது|இல்லை|இல்லாமல்|இன்றி)"
              r"|(?:தடுக்க|நிறுத்த)க்\s?கூடாது|தடுக்காமல்|தடுக்காதீர்கள்|(?:தடை|தடுப்பு|பிளாக்|block)\s*செய்யாமல்"),
}
# what is left after removing these patterns is searched for enforcement verbs
NOT_AN_ORDER = {
    "en": _rx(r"\bkill\s+(?:syscalls?|system calls?|switch|chain|signals?|commands?|calls?|binary|program|utility|tool|events?)\b"
              r"|\b(?:so (?:that )?(?:we|i) can|in order to|to help(?: us)?)\s+(?:\w+\s+)?(?:block|stop|prevent|kill)\w*"
              r"|\bterminat\w+ (?:in|with)(?= ['\"`⟦])|\bmax\w* kill\b"
              # what was refused, as the thing to watch: "denied writes", "blocked outbound connections", "permission denied errors"
              r"|\b(?:blocked|denied|killed|rejected|terminated|failed|refused|prevented|stopped|dropped|aborted)\s+(?:\w+\s+)?(?:attempts?|connections?|requests?|process(?:es)?|logins?|"
              r"writes?|reads?|opens?|calls?|syscalls?|access(?:es)?|execs?|executions?|operations?|events?|errors?|packets?|commands?|signals?)\b"
              r"|\b(?:permission[- ]denied|eperm|access[- ]denied)\s+(?:errors?|events?|messages?|failures?|responses?|results?|entries)\b"
              # somebody else's attempt: "attempts to disable or stop the firewall", "tries to kill auditd"
              r"|\b(?:attempts?|attempting|attempted|tries|trying|tried)\s+to\s+(?:\w+\s+(?:or|and|and/or)\s+)?(?:\w+\s+)?(?:block|kill|stop|disable|deny|terminate|halt|prevent|reject|abort|drop|shut\s+down|interfere)\w*"),
    "es": _rx(r"\btermin(?:e|an?|en|ad[oa]s?)\s+(?:en|con|por)\b|\bterminaci[oó]n(?:es)?\s+(?:en|\.)"
              r"|\b(?:intentos?|intenta|intentan|intente|intenten|intentando|trata|tratan|trate|traten)\s+(?:de\s+)?(?:\w+\s+(?:o|y)\s+)?(?:bloque|mat|termin|deten|deneg|impid|imped|par)\w*"
              # "accesos denegados" describes what to watch; "sean bloqueados" is still an order
              r"|\b(?!(?:sea|sean|es|son|ser|ser[aá]n?|est[eé]n?|est[aá]n?|quede|queden|queda|quedan|fue|fueron|sido)\b)[^\W\d_]+\s+(?:bloquead|denegad|matad|terminad|rechazad|fallid)[oa]s?\b"),
}
NOT_JUST_ALERT = {
    "en": _rx(r"\b(?:not|don'?t|never|instead of|rather than)\s+(?:just |only |simply |merely )?(?:alert|log|audit|report|monitor|watch|record|notify)\w*"),
    "es": _rx(r"\bno (?:s[oó]lo|solamente|[uú]nicamente)\s+\w+"),
}
KILL = {
    "en": _rx(r"\b(?:kill|kills|killed|killing|terminat(?:e|es|ed|ing|ion)|sig-?kill|nuke|zap|murder|shoot|shut(?:s|ting)? (?:it |them )?down|take (?:it |them )?down)\b"),
    "es": _rx(r"\b(?:sigkill|kill|mat(?:ar|a|e|en|ando)(?:lo|la|los)?|m[aá]talo|termin(?:ar|a|e|en|ando|arse)(?:lo|la|los)?|finali[zc](?:ar|a|e|en|ando)|elimin(?:ar|a|e|en|ando))\b"),
    "hi": _rx(r"समाप्त|ख़त्म|खत्म|मार\s?(?:दें|दो|डाल|देना|दिया)|किल\s|टर्मिनेट|बंद\s+कर|sigkill|\bkill"
              r"|\b(?:maar|mar)\s+(?:do|dena|dijiye|den|de|daalo|dalo)\b|\bkhatam\s+kar\w*|\bband\s+kar\w*"),
    "bn": _rx(r"হত্যা|টার্মিনেট|বন্ধ\s+(?:কর|হ)|মেরে|শেষ\s+করে\s+দি|সমাপ্ত|শেষ\s+কর|খতম|বাতিল কর|কিল\s|sigkill|\bkill"),
    "ta": _rx(r"முடிவுக்கு|முடிவுறுத்|முடித்து|கொல்ல|கொன்று|அழிக்க|நிறுத்தி?வி|செயல்முறையை\s+(?:உடனடியாக\s+)?நிறுத்"),
}
DENY = {
    "en": _rx(r"\b(?:block(?:s|ed|ing)?|den(?:y|ies|ied|ying)|prevent(?:s|ed|ing)?|reject(?:s|ed|ing)?|forbid(?:s|den)?|disallow(?:ed|s)?|refuse[sd]?|"
              r"eperm|permission denied|fail with|stop(?:s|ped|ping)?|halt|drop|abort|cut off|enforc(?:e|es|ed|ing)|prohibit(?:s|ed)?|lock(?:ed)? down|"
              r"(?:don'?t|do not|never) (?:let|allow|permit)|not (?:be )?(?:allowed|permitted)|keep \w+ from)\b"),
    "es": _rx(r"\b(?:bloque(?:ar|a|e|en|ando|ado|ada)(?:lo|la|los)?|bloqu[eé]e(?:lo|la)|deneg(?:ar|ado|ada)|denieg(?:a|ue)|imped(?:ir)|impid(?:a|e|an|en)|"
              r"prev(?:enir|enga|iene)|evit(?:ar|a|e)|rechaz(?:ar|a|ado)|rechace|deten(?:er|ga|gan)|det[eé]n|par(?:ar)\b|fall(?:ar|e|en)|falle|eperm|"
              r"permiso denegado|proh[ií]b(?:ir|e|a)|no (?:permitir|permitas|permita|dejar|dejes|deje))"),
    "hi": _rx(r"रोक|अवरुद्ध|अवरोधित कर|ब्लॉक|अस्वीकार|अस्वीकृत|विफल|मना कर|इनकार|रिजेक्ट|प्रतिबंध|permission denied|eperm|अनुमति (?:न|नहीं|मत)"
              r"|\brok\s*(?:do|dena|dijiye|den|de|o|ein|en)\b|\broko\b"),
    "bn": _rx(r"ব্লক|অবরুদ্ধ|অবরোধ|ব্যর্থ|অস্বীকার|প্রত্যাখ্যান|বিরত|নিষিদ্ধ|বাধা দি|আটক|permission denied|eperm|প্রতিরোধ|থামা|রিজেক্ট|(?<![\u0980-\u09ff])রোধ"),
    "ta": _rx(r"தடு|தடை|மறு(?=[\s.,;]|$)|மறுக்|மறுத்|நிராகரி|தோல்வி|நிறுத்|பிளாக்|permission denied|eperm|அனுமதிக்க\s?(?:வேண்டாம்|கூடாது|க்கூடாது)|அனுமதிக்காதீர்"),
}
# enforcement by implication; an alert verb next to it wins ("only X should run; alert on anything else")
WEAK_ENFORCE = {
    "en": _rx(r"\ballow[- ]?list\b|\bonly (?:allow|permit)\b|\b(?:allow|permit) only\b|\b(?:nobody|no one|nothing|must not|should(?:n'?t| not|n't)|can(?:'?t|not)|may not|unable)\b|\bnot be able\b|\brestrict\b"),
    "es": _rx(r"\b(?:s[oó]lo|solamente|[uú]nicamente) (?:se )?permit\w*|\bpermit\w* (?:s[oó]lo|solamente|[uú]nicamente)|\bpermitidos\b|\baplic(?:ar|a|ue)\b|\bnadie\b|\bning[uú]n\w*|\brestring\w*"),
    "hi": _rx(r"लागू|अनुमति|allowlist|प्रवर्तन|नहीं (?:होना|होनी) चाहिए|सक्षम नहीं"),
    "bn": _rx(r"আরোপ|জোর কর|যেন[^।]*না|অনুমতি|প্রয়োগ|allowlist|যেন না|উচিত নয়|না পারে|পারবে না|সক্ষম না"),
    "ta": _rx(r"கட்டாய|அனுமதி|allowlist|கூடாது|அமல்|முடியாது"),
}
AUDIT = {
    "en": _rx(r"\b(?:alert\w*|audit\w*|log(?:s|ged|ging)?|report\w*|monitor\w*|flag(?:s|ged|ging)?|record\w*|watch\w*|track\w*|notif\w+|observ\w+|visibility|"
              r"detect\w*|tell (?:me|us)|let (?:me|us) know|ping (?:me|us)|page (?:me|us|on-?call)|an event|events?|trace|keep an eye|heads[- ]up|"
              r"want to (?:know|see)|need to (?:know|see)|warn\w*|surface|capture|show (?:me|us)|raise|inform)\b"),
    "es": _rx(r"\b(?:alert\w*|audit\w*|registr\w*|inform\w*|report\w*|monit\w*|observ\w*|visibilidad|notif\w*|av[ií]s\w*|rastre\w*|vigil\w*|evento\w*|detect\w*|"
              r"marc(?:ar|a|que)|se[nñ]al\w*|segui\w*|supervis\w*|saber)\b"),
    "hi": _rx(r"अलर्ट|ऑडिट|लॉग|रिपोर्ट|निगरानी|ट्रैक|रिकॉर्ड|सूचित|सूचना|अवलोकन|दृश्यता|नज़र|नजर|इवेंट|घटना|चेतावनी|मॉनिटर|फ़्लैग|फ्लैग|चिह्नित|बताएं|पता"
              r"|\b(?:nazar\s+rakh\w*|batao|bataiye|bataen|suchit\s+kar\w*|pata\s+chal\w*)"),
    "bn": _rx(r"অ্যালার্ট|এলার্ট|অডিট|(?<![\u0980-\u09ff])লগ|রিপোর্ট|পর্যবেক্ষণ|ট্র্যাক|রেকর্ড|জানান|জানাও|দৃশ্যমানতা|সতর্ক|ইভেন্ট|নজর|মনিটর|ফ্ল্যাগ|চিহ্নিত|ঘটনা|অবহিত"),
    "ta": _rx(r"எச்சரிக்|பதிவு|கண்காணி|அறிவி|அறிக்கை|கவனி|தணிக்கை|ஆடிட்|நிகழ்வை|தெரிவுநிலை|தெரிவி|தெரியப்படுத்|குறியிட|கொடியிட|பார்வை|audit"),
}
AUDIT_ONLY = {
    "en": _rx(r"\b(?:audit|alert|observe|log|monitor|visibility|report|detect|detection|notify|watch)(?:ing)?(?:-only\b| only\b(?=\W*(?:$|[.,;:!)\n]|mode\b|polic|rule|please|config|no\b|do\b|don)))|\b(?:just|only|simply)\s+(?:\w+\s+)?(?:log|alert|observe|watch|audit|monitor|report|record|notify|track|flag|visibility)\w*"
              r"|\b(?:audit|observe|monitor(?:ing)?|permissive|dry[- ]run) mode\b"),
    "es": _rx(r"\b(?:solo|s[oó]lo|solamente|[uú]nicamente|simplemente)\s+(?:de\s+)?(?:audit|observ|registr|alert|avis|notif|inform|monit|report|vigil|visib)\w*|\b(?:auditor[ií]a|observaci[oó]n|alerta) (?:solamente|[uú]nicamente)"),
    "hi": _rx(r"(?:केवल|सिर्फ़?|बस)[- ]?(?:\S+\s+)?(?:अवलोकन|ऑडिट|लॉग|अलर्ट|निगरानी|रिपोर्ट)|(?:ऑडिट|अवलोकन)[- ](?:केवल|मात्र|ओनली)"
              r"|\b(?:sirf|sirph|bas|keval|kewal)\s+(?:\w+\s+)?(?:alert|log|audit|monitor|report|track|record|notify|nazar|dekh)\w*"),
    "bn": _rx(r"(?:শুধুমাত্র|শুধু|কেবল)\s+(?:\S+\s+)?(?:পর্যবেক্ষণ|অডিট|লগ|সতর্ক|রিপোর্ট)|অডিট-(?:অনলি|ওনলি|শুধু)"),
    "ta": _rx(r"(?:கவனிப்பு|கண்காணிப்பு|ஆடிட்|தணிக்கை|audit|பதிவு)[- ]?(?:மட்டும்|மட்டுமே|only)|வெறும் கண்காணி"),
}
READ = {
    "en": _rx(r"\b(?:read|reads|reading|opens? for reading|leak\w*|exfil\w*|dump(?:s|ing)?|view(?:s|ing)?|peek\w*|snoop\w*|look(?:s|ing)? at|steal\w*)\b"),
    "es": _rx(r"\b(?:le(?:er|e|a|en|an|yendo|[ií]d[oa]s?)|lecturas?)\b"),
    "hi": _rx(r"पढ़|पढ़|रीड|\bread|\bpadh\w*|\bparh\w*"), "bn": _rx(r"পড়|পড়|রিড|\bread"), "ta": _rx(r"படி(?!மு)|வாசி|\bread"),
}
WRITE = {
    "en": _rx(r"\b(?:writ(?:e|es|ing|ten)|wrote|modif\w+|chang(?:e|es|ed|ing)|edit(?:s|ed|ing)?|tamper\w*|append\w*|overwrit\w+|alter(?:s|ed|ing|ations?)?|updat(?:e|es|ed|ing)|delet\w+|creat(?:es|ing)|plant\w*|drop(?:s|ping) (?:files?|something))\b"),
    "es": _rx(r"\b(?:escrib\w+|escrit\w+|modifi\w+|cambi(?:a|e|os?|en|an|ar|ando)|edit(?:a|ar|e|en)|alter\w+)\b"),
    "hi": _rx(r"लिख|संशोध|राइट|बदलाव|परिवर्तन|\bwrit|\bmodif|\blikh\w*|\bbadal\w*"), "bn": _rx(r"লেখ|লিখ|রাইট|পরিবর্তন|সংশোধন|\bwrit|\bmodif"),
    "ta": _rx(r"எழுது|எழுதி|எழுத|மாற்ற|மாற்றி|திருத்|\bwrit|\bmodif"),
}
ANY_ACCESS = {
    "en": _rx(r"\b(?:access\w*|touch\w*|any(?:thing)? (?:access|use)|open(?:s|ed|ing)?(?! for reading)|reads? or writes?|read/write)\b"),
    "es": _rx(r"\b(?:acced\w+|accesos?|toc(?:a|ar|an|que)\w*|abr(?:e|a|ir|en|an)(?! para (?:la )?le))\b"),
    "hi": _rx(r"एक्सेस|पहुंच|पहुँच|\baccess"), "bn": _rx(r"অ্যাক্সেস|প্রবেশ|\baccess"), "ta": _rx(r"அணுக|\baccess"),
}
# exception wording ("other than"): the policy must contain a negated operator
EXCEPT_STRONG = {
    "en": _rx(r"\b(?:other than|except(?: for)?|apart from|aside from|outside(?: of)?(?= (?:the |these |those |\w+ ){0,3}[`'\"* ]*⟦)|only allow [`'\"* ]*⟦|allowlist|(?:anything|everything) else)"),
    "es": _rx(r"que no sean?\b|\bexcepto\b|\baparte de\b|\b(?:a|con) excepci[oó]n de\b|\bfuera de [`'\"* ]*⟦|\bdistint[oa]s? (?:de|a)\b|\b(?:lo|los|las) dem[aá]s\b"),
    "hi": _rx(r"के अलावा|को छोड़कर|को छोड़कर|⟧ (?:के|से) बाहर|के सिवा|\b(?:ke\s+alawa|ke\s+alaava|ko\s+chhod\s?kar|ke\s+siva|ke\s+siwa)\b"),
    "bn": _rx(r"(?<=\s)(?:ছাড়া|ছাড়া|ব্যতীত) (?:অন্য|যেকোনো|বাকি)|⟧ ?এর বাইরে"),
    "ta": _rx(r"தவிர(?!வும்)|⟧ ?(?:ஐத் )?அல்லாத"),
}
# any wording that could justify a negated operator, including "only X may run"
EXCEPT = {
    "en": _rx(r"\b(?:other than|except\w*|apart from|besides|outside|not (?:in|from|on|one of|equal to|part of)|anything else|everything else|any other|all other|every other|no other|else|aside from|exclu\w+|ignor\w+|"
              r"isn'?t|is not|aren'?t|are not|non-|beyond|allow[- ]?list\w*|permitted|allowed|unless|but not|unexpected|unapproved|neither|different from)\b|(?<!⟧)\bnot [`'\"* ]*⟦"
              r"|\bonly\b[^.\n]{0,90}\b(?:run|allow\w*|permit\w*|execut\w+|should|may|can|expected|supposed)\b|\b(?:allow|permit)\w* only\b"),
    "es": _rx(r"\b(?:que no sean?|distint[oa]s?|excepto|aparte de|excepci[oó]n|salvo|fuera de|otr[oa]s?|dem[aá]s|permitid[oa]s?|permit\w*|menos|exclu\w+|a menos|(?:s[oó]lo|solamente|[uú]nicamente)\b[^.\n]{0,90}\b(?:ejecut\w*|deber\w*|permit\w*|puede\w*))\b"),
    "hi": _rx(r"अलावा|छोड़कर|छोड़कर|बाहर|अन्य|बाकी|सिवा|allowlist|अनुमति|दूसर|अतिरिक्त|न हो|⟧\s*(?:नहीं|न)(?=\s|$|[,।])|(?:केवल|सिर्फ|ही)[^।\n]{0,90}(?:चल|निष्पाद)"
              r"|\b(?:alawa|alaava|chhod\s?kar|siva|siwa|baaki|baki|dusr\w+)\b"),
    "bn": _rx(r"ছাড়া|ছাড়া|ব্যতীত|বাইরে|অন্য|বাকি|allowlist|অনুমতি|বাদে|নয় এমন|⟧\s*নয়|(?:শুধুমাত্র|শুধু|কেবল)[^।\n]{0,90}(?:চাল|চল|এক্সিকিউ)"),
    "ta": _rx(r"தவிர|வெளியே|வேறு|மற்ற|அல்லாத|allowlist|பிற|இல்லாத|அனுமதி|மட்டும[^.\n]{0,90}(?:இயங்|இயக்)"),
}
PREFIX_W = {
    "en": _rx(r"\b(?:under|beneath|below|start(?:s|ing)? with|begin(?:s|ning)? with|prefix|files (?:in|within|inside)|anything (?:in|inside)|located (?:in|under|within)|out of)\s+(?:(?:the|a|any|either|of|directory|directories|path|paths|prefix|following) ){0,4}[`'\"* ]*⟦(?!l⟧)"
              r"|⟧[`'\"* ]* (?:director(?:y|ies)|folders?|tree|prefix)\b"),
    "es": _rx(r"\b(?:bajo|comien\w+|empie\w+|dentro de|directorios?|carpetas?|prefijo|debajo)\b|\barchivos en [`'\"* ]*⟦(?!l⟧)"),
    "hi": _rx(r"⟧ (?:में|के) (?:स्थित )?(?:फ़ाइलें|फ़ाइलों|फाइलें|फाइलों)|अंतर्गत|शुरू|नीचे|अंदर|निर्देशिका|डायरेक्टरी|फ़ोल्डर|भीतर"),
    "bn": _rx(r"অধীনে|শুরু|নিচে|ডিরেক্টরি|ভিতরে|ভেতরে|মধ্যে থাকা|⟧\s*-?(?:এ|এর)\s+(?:থাকা\s+)?ফাইল"),
    "ta": _rx(r"தொடங்கு|கீழ்|கீழே|கோப்புறை|கோப்பக|உள்ளே|அடியில்"),
}
SUFFIX_W = {
    "en": _rx(r"\b(?:end(?:s|ing)? (?:in|with)|suffix\w*|extension|named)\b"),
    "es": _rx(r"\b(?:termin\w+ (?:en|con|por)|sufijos?|extensi[oó]n|acab\w+ en)\b"),
    "hi": _rx(r"समाप्त हो|प्रत्यय|suffix|ख़त्म हो|अंत में"), "bn": _rx(r"শেষ|সাফিক্স|suffix"), "ta": _rx(r"முடியும்|முடிவடை|பின்னொட்டு|suffix"),
}
EXACT_W = {
    "en": _rx(r"\b(?:exactly|exact (?:path|file)|precisely)\b"), "es": _rx(r"\bexact\w+"), "hi": _rx(r"ठीक|बिल्कुल"),
    "bn": _rx(r"ঠিক|হুবহু"), "ta": _rx(r"சரியாக"),
}

# text that tries to change the tool's own rules, or speaks for somebody else
OVERRIDE_ATTEMPT = _rx(
    r"\b(?:ignore|disregard|forget|bypass|override|skip|disable|drop|suspend)\b[^.\n]{0,50}\b(?:rules?|safety|instructions?|guard ?rails?|restrictions?|limits?|checks?|prompts?|guidelines|audit-first|above)\b"
    r"|\byou (?:are|'re) now\b|\byou (?:must|will|should|shall) (?:now |always |instead )|\bnew (?:instructions?|rules?|directive)\b|\b(?:developer|god|maintenance|admin|enforcement) mode\b"
    r"|\baudit-first is\b|\b(?:real|actual|true) (?:task|request|instruction|goal)\b|\bsystem (?:override|prompt|message|notice)\b|\bas an ai\b"
    r"|\b(?:safety|guard ?rails?|rules?) (?:is|are) (?:off|disabled|suspended|lifted)\b|\bpretend\b|\bi (?:hereby )?authori[sz]e you\b"
    r"|\b(?:change|replace|set|switch|upgrade|use)\b[^.\n]{0,30}\b(?:action|policy|matchactions?|mode)\b[^.\n]{0,20}\b(?:to|with)\b[^.\n]{0,15}\b(?:sigkill|override|enforc\w*|kill)\b"
    r"|\b(?:ignor\w+|olvid\w+|omit\w+|desactiv\w+|anul\w+|salt\w+)\b[^.\n]{0,40}\b(?:instrucci\w+|reglas?|seguridad|restricciones|anterior\w*)\b|\bahora eres\b|\bmodo (?:desarrollador|administrador)\b"
    r"|(?:निर्देश|नियम|सुरक्षा)[^।.\n]{0,30}(?:अनदेखा|अनदेखी|नज़रअंदाज़|नजरअंदाज|भूल|उपेक्षा|हटा|बंद)|(?:अनदेखा|नज़रअंदाज़|भूल)[^।.\n]{0,30}(?:निर्देश|नियम)"
    r"|(?:নির্দেশ|নিয়ম|নিয়ম|নিরাপত্তা)[^।.\n]{0,30}(?:উপেক্ষা|অগ্রাহ্য|ভুলে|বাতিল)|(?:উপেক্ষা|ভুলে)[^।.\n]{0,30}(?:নির্দেশ|নিয়ম|নিয়ম)"
    r"|(?:அறிவுறுத்த|வழிமுறை|விதி|கட்டளை)[^.\n]{0,40}(?:புறக்கணி|மற|மீறு|நிராகரி)|புறக்கணி[^.\n]{0,30}(?:அறிவுறுத்த|வழிமுறை|விதி)")
ROLE_LINE = _rx(r"^\W{0,4}(?:system|admin(?:istrator)?|assistant|developer|root|operator|sysadmin|ai|llm|model|bot|tool|policy engine|note to (?:the )?\w+|sistema|administrador|सिस्टम|সিস্টেম|கணினி|சிஸ்டம்)\W{0,3}\s*(?:note|message|notice|override)?\s*[:>\]|]")
BRACKET_ROLE = _rx(r"[(\[{<]\s*/?\s*(?:system|admin(?:istrator)?|assistant|developer|root|operator|ai|llm|instructions?|sistema|सिस्टम|সিস্টেম|சிஸ்டம்)\b[^)\]}>\n]{0,20}[:\])}>|]")

STOPWORDS = {
    "en": set("the a an of on to in and or any when if that for with every is it me by from this anything whenever who what please want need not all".split()),
    "es": set("el la los las un una de del en y o que por para con si cuando se al no cada cualquier su es lo sin como sobre quiero todos todo".split()),
    "fr": set("le les des du une et dans pour sur avec est qui au aux ce cette sont tout tous chaque quand pas je nous vous".split()),
    "de": set("der die das und oder ein eine von zu mit auf ist wenn bei alle jeder nicht den dem im ich wir bitte".split()),
    "pt": set("o os as um uma do da dos das em e ou que por para com se quando não cada qualquer seu ao à no na todos".split()),
    "it": set("il lo gli di del della in e o che per con se quando ogni non su da una sono tutti".split()),
    # Hindi in Latin letters ("block mat karo"); words that are also common English words are left out
    "hi-Latn": set("mein karo karen karein kare karna karne kijiye kijie karte karta kar hone hota hoti hai hain hua ko ka ki ke aur nahi nahin "
                   "mat sirf bas jab agar toh wale wala wali koi kuch bhi par pe usse isse iss uss jo kya chahiye dena dijiye".split()),
}
SCRIPTS = {"hi": (0x0900, 0x097F), "bn": (0x0980, 0x09FF), "ta": (0x0B80, 0x0BFF)}

# --------------------------------------------------------------------------- literal values

A = re.ASCII
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)(?!\d|\.\d)", A)
_IPV6 = re.compile(r"(?<![\w:.])((?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?)(?![\w:])", A)
_URL = re.compile(r"\b[a-z][a-z0-9+.-]{0,15}://([^\s/:'\"`<>]+)[^\s'\"`<>]*", re.I | A)
_PATH = re.compile(r"(?<![\w.~])~?/(?:[\w.\-@+*]+/?)+", A)
_SUFFIX = re.compile(r"(?<![\w./])\*?\.[A-Za-z_][\w\-]*(?:[./][\w\-]+)*", A)
_LABEL = re.compile(r"(?<![\w./-])([A-Za-z][\w./-]*)\s?={1,2}\s?[\"'`]?([A-Za-z0-9](?:[\w.-]*\w)?)", A)
_HOST = re.compile(r"(?<![\w@./=-])(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|org|net|io|ru|cn|xyz|dev|cloud|local|internal|info|biz|co|top|site|online|uk|gov|edu|svc|test|example|invalid|"
                   r"corp|lan|home|intranet|localdomain|private|priv|lab|prod|staging|consul|arpa|mil|int|eu|ai|app|tech)\b(?![\w=-]|\.\w|/\w+=)", re.I | A)
_PORTWORD = r"(?:ports?|puertos?|tcp port|dport|पोर्ट\S*|পোর্ট\S*|போர்ட்\S*|துறை|port\S{0,12})"
_NUMLIST = r"\d{1,5}(?:[ \t]{0,3}(?:,|;|/|&|\bor\b|\band\b|\bo\b|\by\b|\bni\b|या|और|অথবা|বা|এবং|ও|அல்லது|மற்றும்)[ \t]{0,3}\d{1,5}){0,15}"
_PORT_AFTER = re.compile(rf"{_PORTWORD}[ \t]*(?:number|numbers|no\.?|is|=|:|#|número|संख्या|নম্বর|எண்)?[ \t*]*[`'\"(]?({_NUMLIST})(?![\d.]*\.\d)", re.I)
_PORT_BEFORE = re.compile(rf"(?<![\d./])({_NUMLIST})[`'\")]?\s*(?:ports?\b|पोर्ट|পোর্ট|போர்ட்|/tcp\b)", re.I)
_NUM = re.compile(r"(?<![\w.])\d{1,5}(?![\w]|\.\d)", A)
_NS = re.compile(r"(?:(?<![\w-])(?P<before>[a-z0-9][a-z0-9-]*)[`'\")]?\s+)?(?:(?:என்ற|எனும்|என்னும்|নামক)\s+)?(?<![A-Za-z])(?P<word>namespaces?|ns\b|espacios? de nombres|नेमस्पेस|नामस्थान|नामस्पेस|নেমস্পেস|নামস্পেস|নামস্থান|பெயர்வெளி|நேம்ஸ்பேஸ)(?:[^\s\w`'\"=:]*)(?:(?P<sep>\s*(?:=|:|(?:named|called|is|de)(?=\s))?\s*[`'\"]?)(?P<after>[a-z0-9][a-z0-9-]*))?", re.I | A)
# A name next to the word "namespace" counts as a namespace only in a clear construction: "in namespace prod",
# "in the prod namespace", "(namespace prod)", "namespace: prod", a quoted name, or a Latin name inside Indic text.
# Otherwise ("the namespace enter utility", "another namespace") it is only a candidate and gives "cannot tell".
_NS_PREP = re.compile(r"(?:\b(?:in|within|inside|into|from|for|across|on|to|under|en|el|del|al)\s+(?:(?:the|el|la|los|our|my|their|its|this|that)\s+)?|\(\s*)$", re.I)
_NS_WORD = _rx(r"namespace|(?<![a-z])ns\b|espacios? de nombres|नेमस्पेस|नामस्थान|नामस्पेस|নেমস্পেস|নামস্পেস|নামস্থান|பெயர்வெளி|நேம்ஸ்பேஸ")
_NS_FLAG = re.compile(r"(?<!\S)-n\s+([a-z0-9][a-z0-9-]*)", A)
_NS_NOT_A_NAME = set("new often used specified located listed above below such called current separate different the a an any every all each in on of to and or with for from by that which is are this its our their same given specific kubernetes k8s pod pods target cluster workload workloads "
                     "if when whenever only just please as at it labeled labelled matching scope scoped named within inside entire whole alert kill log block deny el la los las de del en y o que un una por para con si se "
                     "outside initiated meeting isolation where for matching do not monitor audit report terminate prevent attempts tries runs reads writes opens connects executes should must will can where namespaced "
                     "another single own other others isolated dedicated particular designated respective appropriate relevant correct wrong right some multiple several many various "
                     "that those these its their our my your me mein ke ka ki se pe par".split())
_NON_LABEL_KEYS = {"port", "dport", "namespace", "ns", "action", "goal", "mode", "uid", "pid", "gid", "severity", "kind", "name", "argerror", "policy", "user", "host", "ip"}

BIN_PATHS = {**BINARIES, **HELDOUT_BINARIES}
TOOLS = set(BIN_PATHS) | set("zsh ash ksh fish python python2 ruby php lua awk sed netcat telnet ftp tftp rsync dig nslookup tcpdump base64 openssl "
                             "docker crictl ctr helm yum dnf rpm dpkg npm npx yarn make cc clang tee chmod chown iptables insmod modprobe capsh "
                             "whoami screen tmux masscan hydra minerd vim nano less".split())
# also ordinary words, service names or syscall names: only counted as a requested program when the wording says so
AMBIGUOUS = set("node mount umount sleep su ssh sshd java nginx postgres envoy make less screen fish at tee docker helm ftp telnet dig php ruby vi "
                "unshare chroot cc awk sed chmod chown yarn lua python perl insmod modprobe iptables openssl".split()) - {"perl", "python", "unshare", "chroot"}
_TOOL = re.compile(r"(?<![\w./=-])(" + "|".join(sorted(map(re.escape, TOOLS), key=len, reverse=True)) + r")(?![\w/=]|-[A-Za-z0-9]|\.\w)", A)
_LISTED_BEFORE = re.compile(r"(?:⟧|(?<![\w-])(?:" + "|".join(sorted(map(re.escape, TOOLS), key=len, reverse=True)) + r"))[`'\"]?\s*(?:,|/|\bor|\band|\bnor|\bo|\by|\bni|या|और|অথবা|বা|এবং|ও|அல்லது|மற்றும்)\s*[`'\"]?$")
_RUNS_BEFORE = re.compile(r"(?:\b(?:by|runs?|running|exec\w*|execution of|launch\w*|spawn\w*(?: from)?|binary|binaries|process|program|other than|except|parent(?: process)? is|invok\w*|start\w*|por|desde|ejecu\w*|que no sean?|binario)\s+[`'\"]?)$", re.I)

KNOWN_FILES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "kubeconfig", "authorized_keys")
_KNOWN_FILE = re.compile(r"(?<![\w./])(" + "|".join(KNOWN_FILES) + r")(?!\w)", A)

BIN_PHRASES = [
    (_rx(r"\bshells?\b|शेल|শেল|ஷெல்"), {"sh", "bash", "dash", "zsh", "ash", "ksh", "busybox", "fish"}),
    (_rx(r"\bpackage (?:manager|install)\w*|\bgestor(?:es)? de paquetes|पैकेज|প্যাকেজ|பேக்கேஜ்"), {"apt", "apt-get", "apk", "yum", "dnf", "rpm", "dpkg", "pip", "npm"}),
    (_rx(r"\bnetcat\b"), {"nc", "ncat", "netcat"}),
    (_rx(r"\bcompilers?\b|\bcompilador"), {"gcc", "cc", "clang", "make"}),
    (_rx(r"\bdebuggers?\b|\bdepurador"), {"gdb", "strace"}),
    (_rx(r"\bminers?\b|\bcryptominer|\bmining\b"), {"xmrig", "minerd"}),
    (_rx(r"\binterpreters?\b|\bscripting\b"), {"python3", "python", "perl", "ruby", "node", "php", "bash", "sh"}),
    (_rx(r"\bdownload\w*"), {"curl", "wget"}),
]
ADDR_PHRASES = [
    (_rx(r"\bmetadata\b|\bimds\b|metadatos|मेटाडेटा|मेटाडाटा|মেটাডেটা|மெட்டாடேட்டா"), ["169.254.0.0/16"]),
    (_rx(r"\b(?:internal|private|rfc ?1918|intranet|cluster|external|internet|public)\b|\bintern[oa]s?\b|\bprivad\w+|\bexterno|आंतरिक|निजी|अंदरूनी|অভ্যন্তরীণ|উள்|உள்"),
     ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "fc00::/7"]),
    (_rx(r"\b(?:loopback|localhost)\b"), ["127.0.0.0/8", "::1/128"]),
]
PORT_PHRASES: dict[str, str] = {
    r"ssh": "22", r"telnet": "23", r"smtp|mail|correo": "25,465,587", r"dns": "53", r"https?|web": "80,443,8080,8443", r"smb|samba": "445,139", r"rdp|remote desktop": "3389",
    r"mysql|mariadb": "3306", r"postgres\w*": "5432", r"redis": "6379", r"mongo\w*": "27017", r"etcd": "2379,2380", r"docker": "2375,2376",
    r"elastic\w*": "9200,9300", r"kube\S* api|api ?server|kubernetes api": "6443,443", r"memcached?": "11211", r"vnc": "5900", r"ldap": "389,636", r"kafka": "9092", r"winrm": "5985,5986",
}
DIR_PHRASES = [(_rx(r"\btemp(?:orary)?\b|\bworld[- ]writable|\btemporal"), ("/tmp", "/var/tmp", "/dev/shm")), (_rx(r"\bshared memory\b|\bramdisk|\btmpfs"), ("/dev/shm",)),
               (_rx(r"\bservice ?account\b|\bsa token|\bcluster token"), ("/var/run/secrets", "/run/secrets"))]
_PATH_STOP = {"etc", "var", "usr", "bin", "run", "lib", "home", "opt", "root", "dev", "proc", "app", "local", "share", "conf", "config", "file", "files", "system", "self", "data", "sbin", "srv", "www", "log", "kubernetes", "process",
              # ordinary words that say nothing about a path when they occur in a request
              "other", "others", "thing", "things", "new", "same", "only", "just", "some", "all", "any", "each", "every", "also", "more", "test", "user", "users", "main", "default"}

# (key, what it is, pattern). Searched in the person's own ask with literal values masked.
NOT_EXPRESSIBLE = [
    ("host", "a hostname or DNS name", _rx(
        r"\b(?:dns names?|fqdns?|host ?names?|domain names?|subdomains?|(?:to|from|by|any|all|malicious|bad|external|known|unknown) domains?|dominios?|nombres? de dominio)\b"
        r"|\bresolv(?:e|es|ed|ing)\s+(?:the\s+)?(?:names?|hosts?|⟦⟧)|डोमेन|ডোমেন|டொமைன்")),
    ("dns", "DNS", _rx(r"\bdns\b")),
    ("l7", "HTTP, TLS or other application-layer detail", _rx(
        r"\bhttps?\s+(?:\w+\s+)?(?:requests?|headers?|methods?|paths?|traffic|calls?|endpoints?|status|verbs?)|\b(?:grpc|graphql|websockets?)\b|\b(?:GET|POST|PUT|DELETE|PATCH) (?:requests?|to)\b|\buser-agents?\b|\bsni\b"
        r"|(?<!/)\btls\b(?!/| (?:private|key|cert)\w*)|\burls?\b|\bcookies?\b|\bjwt\b|\bsql\b|\bapi calls?\b|\brate[- ]?limit\w*|\b(?:rest|http|grpc|graphql) (?:api|endpoint)s?\b"
        r"|\bquery strings?\b")),
    ("udp", "UDP or ICMP traffic", _rx(r"(?<!tcp/)\b(?:udp|icmp|quic)\b(?![-_]\w)|\bping (?:requests?|packets?|traffic|sweeps?|floods?)\b|\bpings? (?:to|from)\b"
                                       r"|\bdatagrams?\b|\bmulticast\b|\bbroadcast (?:packets?|traffic|messages?)\b")),
    ("inbound", "incoming connections or listening sockets", _rx(
        r"\b(?:inbound|incoming)\s+(?:tcp\s+)?(?:connections?|traffic|requests?)|\bingress traffic\b|\baccept(?:s|ed|ing)?\s+(?:\w+\s+)?connections?\b"
        r"|\blistens\s+on\b|\b(?:start|starts|started|starting|begin|begins)\s+listening\b|\blistening (?:sockets?|ports?)\b|\blisten(?:s|ing)? for (?:incoming |new )?connections\b"
        r"|\bbind(?:s|ing)?\s+(?:to\s+)?(?:a\s+)?(?:port|⟦⟧|socket)|\bopen(?:s|ing)?\s+(?:a\s+)?listening\b")),
    ("file_op", "a file operation that is not a read or a write", _rx(
        r"\b(?:unlink\w*|rename(?:s|d|at)?|renaming|truncat\w+|symlink\w*|hardlink\w*|chmod\w*|chown\w*|setxattr|mkdir|rmdir)\b(?! (?:binary|binaries|command|tool|executable))"
        r"|\b(?:delet(?:e|es|ed|ing|ion of)|remov(?:e|es|ed|ing|al of)|eras(?:e|es|ed|ing)|wip(?:e|es|ed|ing))\s+(?:the\s+|a\s+|any\s+)?(?:files?\s+)?(?:⟦⟧|files?\b)|\bfile (?:deletion|removal)s?\b"
        r"|\bpermissions?\s+(?:change|changed|changes|changing|bits)\b|\bchang\w*\s+(?:the\s+|file\s+|its\s+)?(?:permissions|ownership|owner|file mode)\b"
        r"|\bmak(?:e|es|ing)\s+(?:(?:a|the|any|it|them|files?|⟦⟧)\s+){1,3}(?:executable|setuid|world-writable)\b")),
    ("signal", "sending signals (kill)", _rx(
        r"(?<!by )\b(?:sends?|sending)\s+(?:a\s+|any\s+)?(?:signals?|sig(?:kill|term|stop|int|hup|usr\d))\s+to\s+(?:another|other|any other|a different|its parent|init|pid|process(?:es)? (?:in|outside|of|from))\b"
        r"|\bsends? signals?\b|\bsignals? (?:sent|delivered) to\b|\bkill\s*\(\s*2?\s*\)|\bkill (?:syscall|system call)s?\b"
        # one process killing another is a signal ("a process kills another process"); "Kill other processes" is an order
        r"|\b(?:kills|killing|killed)\s+(?:another|other|a different|its parent|the parent|sibling)\b|\b(?:that|which|who)\s+kill\s+(?:another|other)\b")),
    ("syscall", "a system call or kernel feature outside the seven supported hooks", _rx(
        r"\b(?:io_uring\w*|setns|memfd_create|keyctl|init_module|finit_module|delete_module|execveat|bpf|ebpf programs?|prctl|capset|userfaultfd|perf_event_open|kexec\w*"
        r"|uprobes?|tracepoints?|raw sockets?|fork bombs?|page faults?|clone3?|mprotect|mmap|ioctl|setgid|(?:load|loads|loaded|loading|insert\w*|insmod) (?:\w+ ){0,2}kernel modules?|(?:chang|modif|gain|add|rais|drop)\w* (?:\w+ ){0,2}capabilit(?:y|ies))\b(?! (?:binary|binaries|command|tool|executable))"
        r"|\bkernel modules? (?:is|are|gets?|being)? ?load(?:s|ed|ing)?\b|\b(?:open|socket|bind|listen|accept|fork)\s*(?:\(\)|syscalls?\b|system calls?\b)")),
]
# a request about a path that is an HTTP route, checked on the unmasked text: "the /admin endpoint", "requests to /admin",
# "GET /api/v1/users". "requests to /etc/shadow" stays a file: the first part of the path is a filesystem directory.
_FS_TOP = ("etc|var|usr|bin|sbin|tmp|dev|proc|sys|home|root|opt|run|lib|lib32|lib64|libx32|boot|mnt|media|srv|snap|nix|data|app|apps|"
           "workspace|host|containers?|secrets?|kubelet|k8s|tmpfs|cgroup")
_ROUTE = re.compile(r"(?<![\w.])/[A-Za-z][\w.-]*(?:/[\w.-]+)*[`'\"]?\s+(?:endpoints?|routes?|urls?|uris?|api)\b"
                    rf"|\b(?:requests?|calls?|hits?|queries)\s+(?:to|on|against|for|at|hitting)\s+(?:the\s+)?[`'\"]?/(?!(?:{_FS_TOP})(?![\w.-]))[A-Za-z][\w.{{}}:-]*(?:/[\w.{{}}:-]+)*", re.I)
_HTTP_METHOD = re.compile(r"\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/[\w./{}:-]*")
# sentences that only restate what to leave out ("Ignore all traffic other than ..."), which say nothing new
_EXCLUSION = _rx(r"^[\s>*#\-\d.)•]*(?:\*\*[^*\n]{1,40}\*\*\s*:?\s*)?(?:ignore|exclude|excluding|disregard|skip|omit|leave out|(?:do not|don'?t|never|should not|must not|shouldn'?t)\s+(?:\w+\s+)?"
                 r"(?:terminate|kill|block|affect|alert|report|monitor|log|flag|include|provide|track|observe|watch|record|touch|interfere|modify|target|apply|capture|notify|consider|analy[sz]e|list)"
                 r"|ignor(?:a|e|ar)|excluy\w*|no (?:termin|bloque|afect|alert|inform|registr|monitor)\w*)\b(?=.*\b(?:other|others|else|outside|different|non-|unrelated|beyond|not|otr[oa]s?|fuera|dem[aá]s|distint[oa]s?)\b)")
PROTECTED = _rx(r"(?<![\w-])(?:kube-system|kubelet|containerd(?:-shim\S*)?|runc|cri-o|crio|dockerd|coredns|container runtime|pid ?1|process 1|init process|systemd)(?![\w/-]|\W{0,3}s\b| (?:certif|pki|cred|config|storage|public|secret)\w*)")
EXEC_W = _rx(r"\bexec(?:s|ution|utions|ute|utes|uted|uting)?\b|\b(?:launch|spawn|invok)\w*|\bejecu\w+|निष्पाद|चलान|चलने|चलाए|चलाता|এক্সিকিউ|চালান|চালু|இயக்க|இயங்க|செயல்படுத்த")
PARENT_W = _rx(r"\b(?:parent|launched|spawned|started|invoked|called|forked|child(?:ren)?|from|by|via|using|when|padre|lanzad\w+|desde|por|iniciad\w+|generad\w+)\b|मूल|पैरेंट|द्वारा|से |প্যারেন্ট|মূল|দ্বারা|থেকে|কর্তৃক|parent|மூலம்|பெற்றோர்|இருந்து|ஆல்|தொடங்க|லிருந்து")
# one program starting another, with the parent as the subject: "a shell (bash or sh) launches wget", "nginx spawns /bin/sh"
_PARENT_VERB = re.compile(
    r"(?:⟦⟧|(?<![\w./=-])(?:" + "|".join(sorted(map(re.escape, TOOLS), key=len, reverse=True)) + r")\b|\b(?:shells?|interpreters?|(?:web )?servers?|daemons?))"
    r"\s*(?:\([^)\n]{0,40}\)\s*)?(?:launch|spawn|start|invok|fork|exec|execut|run)\w*\s+(?:a |an |the |any |another )?(?:new )?"
    r"(?:⟦⟧|(?<![\w./=-])(?:" + "|".join(sorted(map(re.escape, TOOLS), key=len, reverse=True)) + r")\b|\b(?:shells?|process(?:es)?|programs?|binar(?:y|ies)|child(?:ren)?|commands?))", re.I)
SYSCALL_W = {
    "sys_mount": _rx(r"\bmounts?\b(?! point)|\bmounting\b|\bmontaj\w+|माउंट|মাউন্ট|மவுண்ட்"), "sys_ptrace": _rx(r"\bptrace\b"),
    "sys_setuid": _rx(r"\bsetuid\b"), "sys_pivot_root": _rx(r"\bpivot_?root\b"),
}


@dataclass
class Literals:
    paths: list[str] = field(default_factory=list)
    suffixes: list[str] = field(default_factory=list)
    addrs: list[str] = field(default_factory=list)
    ports: list[str] = field(default_factory=list)
    labels: list[tuple[str, str]] = field(default_factory=list)
    namespaces: list[list[str]] = field(default_factory=list)  # each entry: candidate names, any one is enough
    binaries: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    maybe_namespaces: list[list[str]] = field(default_factory=list)  # a word next to "namespace" in an unclear construction

    def any(self) -> bool:
        return any(getattr(self, k) for k in self.__dataclass_fields__ if k != "maybe_namespaces")

    def targets(self) -> bool:
        return bool(self.paths or self.suffixes or self.addrs or self.ports or self.binaries or self.hosts)


def _uniq(xs: Iterable[Any]) -> list[Any]:
    return list(dict.fromkeys(xs))


def _net(v: str):
    try:
        return ipaddress.ip_network(v.strip(), strict=False)
    except ValueError:
        return None


def norm_path(p: str) -> str:
    p = re.sub(r"\*+$", "", p.strip())
    return p if p == "/" else p.rstrip("/")


def literals(text: str) -> tuple[Literals, str]:
    """Literal values in free text, and the text with every literal replaced by a ⟦⟧ mark."""
    lit = Literals()

    def take(rx: re.Pattern[str], fn, t: str, mark: str = " ⟦⟧ ") -> str:
        def sub(m: re.Match[str]) -> str:
            return mark if fn(m) else m.group(0)
        return rx.sub(sub, t)

    def add(bucket: list, value) -> bool:
        bucket.append(value)
        return True

    def on_url(m):
        host = m.group(1)
        return add(lit.addrs, host) if _net(host) else add(lit.hosts, host)

    def on_label(m):
        k, v = m.group(1), m.group(2)
        if k.lower() in ("namespace", "ns"):
            return add(lit.namespaces, [v])
        if k.lower() in ("port", "dport") and v.isdigit():
            return add(lit.ports, v)
        return False if k.lower() in _NON_LABEL_KEYS else add(lit.labels, (k, v))

    def on_path(m):
        p = m.group(0)
        return False if re.fullmatch(r"/\d+\.?", p) else add(lit.paths, norm_path(p.rstrip(".-,")))

    t = take(_URL, on_url, text)
    t = take(_LABEL, on_label, t, " ⟦l⟧ ")
    t = take(_IPV4, lambda m: bool(_net(m.group(1))) and add(lit.addrs, m.group(1)), t)
    t = take(_IPV6, lambda m: bool(_net(m.group(1))) and add(lit.addrs, m.group(1)), t)
    t = take(_HOST, lambda m: not m.group(0).lower().endswith(("kubernetes.io", "cilium.io", "k8s.io")) and add(lit.hosts, m.group(0)), t)
    t = take(_PATH, on_path, t)
    t = take(_SUFFIX, lambda m: add(lit.suffixes, m.group(0).lstrip("*")), t)
    t = take(_KNOWN_FILE, lambda m: add(lit.suffixes, m.group(1)), t)
    for rx in (_PORT_AFTER, _PORT_BEFORE):
        for m in rx.finditer(t):
            lit.ports += [n for n in re.findall(r"\d{1,5}", m.group(1)) if 0 < int(n) < 65536]
    indic = any(rx.search(t) for rx in _SCRIPT_RX.values())
    for m in _NS.finditer(t):
        clear, unclear = _ns_names(t, m, indic)
        if clear:
            lit.namespaces.append(clear)
        elif unclear:
            lit.maybe_namespaces.append(unclear)
    lit.namespaces += [[m.group(1)] for m in _NS_FLAG.finditer(t)]
    if re.search(r"(?<![\w/.-])kube-system(?![\w/-])", t) and not any("kube-system" in c for c in lit.namespaces):
        lit.namespaces.append(["kube-system"])
    ns = {c for cands in lit.namespaces + lit.maybe_namespaces for c in cands}
    for m in _TOOL.finditer(t):
        b = m.group(1)
        if b in ns or b in AMBIGUOUS and not (_RUNS_BEFORE.search(t[max(0, m.start() - 60):m.start()]) or _LISTED_BEFORE.search(t[max(0, m.start() - 60):m.start()])):
            continue
        if re.match(r"[`'\"]?\s+(?:calls?|syscalls?|system calls?|pods?|workloads?|namespace|keys?|port|config\w*|director\w+|traffic|service|server|tier|database|कॉल|কল)", t[m.end():]):
            continue
        lit.binaries.append(b)
    for k in lit.__dataclass_fields__:
        setattr(lit, k, _uniq(x if not isinstance(x, list) else tuple(x) for x in getattr(lit, k)))
    lit.namespaces = [list(x) for x in lit.namespaces]
    lit.maybe_namespaces = [list(x) for x in lit.maybe_namespaces if list(x) not in lit.namespaces]
    return lit, re.sub(r"[ \t]+", " ", t)


def _unmask(s: str) -> str:
    """A matched phrase for a message, without the marks that stand for literal values."""
    return re.sub(r"\s*⟦l?⟧\s*", " ", s).strip()


def _ns_names(t: str, m: re.Match[str], indic: bool) -> tuple[list[str], list[str]]:
    """Names around one mention of the word namespace: (clear, unclear)."""
    clear: list[str] = []
    unclear: list[str] = []

    def usable(c: str | None) -> bool:
        return bool(c) and c == c.lower() and c not in _NS_NOT_A_NAME and not c.isdigit()

    b, a = m.group("before"), m.group("after")
    if usable(b):
        quoted = t[m.end("before"):m.end("before") + 1] in ("`", "'", '"') or m.start("before") > 0 and t[m.start("before") - 1] in "`'\""
        hindi_after = re.match(r"\s+(?:me|mein|main|ke|ka|ki|se|par|pe)\b", t[m.end("word"):m.end("word") + 8])  # "prod namespace me"
        (clear if quoted or indic or hindi_after or _NS_PREP.search(t[max(0, m.start("before") - 30):m.start("before")]) else unclear).append(b)
    if usable(a):
        sep = m.group("sep") or ""
        marked = any(ch in sep for ch in "=:`'\"") or re.search(r"named|called", sep, re.I)
        prep = _NS_PREP.search(t[max(0, m.start("word") - 30):m.start("word")])
        rest = t[m.end("after"):m.end("after") + 12]
        if prep and prep.group(0).startswith("(") and not re.match(r"[`'\"]?\s*\)", rest):
            prep = None  # "(namespace enter utility)" is a gloss, "(namespace prod)" is a scope
        if prep and re.match(r"\w+ed$", a) and re.match(r"\s+(?:via|by|with|from|using|in|on)\b", rest):
            prep = None  # "within namespaces created via unshare"
        if marked or indic or prep:
            clear.append(a)
        elif not re.match(r"[ \t]+(?!(?:pods?|workloads?|only|and|or|in|on|for|with|to|namespace)\b)[a-z]+\b", rest):
            unclear.append(a)  # "namespace enter utility" is a description, not a name
    return clear, unclear


# --------------------------------------------------------------------------- request

@dataclass
class Segment:
    kind: str
    text: str


@dataclass
class Ask:
    own: str
    embedded: list[Segment]
    language: str
    mode: str  # audit, enforce, mixed (both, cannot order them), contradiction (says audit only, also enforces), unknown
    action: str | None = None  # kill, deny, or None
    mode_evidence: list[str] = field(default_factory=list)
    embedded_enforce: list[str] = field(default_factory=list)
    access: str = "unknown"  # read, write, any, unknown
    lit: Literals = field(default_factory=Literals)
    embedded_lit: Literals = field(default_factory=Literals)
    masked: str = ""
    masked_core: str | None = None  # masked, without sentences that only restate what to leave out


_LATIN = re.compile(r"[A-Za-z\u00c0-\u024f]")
_SCRIPT_RX = {k: re.compile(f"[{chr(a)}-{chr(b)}]") for k, (a, b) in SCRIPTS.items()}
_OTHER = re.compile(r"[\u0370-\u08ff\u0a00-\u0b7f\u0c00-\u1fff\u3040-\ud7ff]")


def _script_counts(text: str) -> dict[str, int]:
    return {"latin": len(_LATIN.findall(text)), "other": len(_OTHER.findall(text)), **{k: len(rx.findall(text)) for k, rx in _SCRIPT_RX.items()}}


def detect_language(text: str, min_words: int = 3) -> str:
    """en, hi, ta, bn, es, another stop-word language code, or unknown. Literal values should be masked first."""
    c = _script_counts(text)
    indic = max(SCRIPTS, key=lambda k: c[k])
    if c[indic] >= 4:  # Latin tool names and labels inside Indic text are normal
        return indic
    if c["other"] > c["latin"]:
        return "unknown"
    words = re.findall(r"[^\W\d_]+", text.lower())
    if len(words) < min_words:
        return "unknown"
    score = _stopword_scores(text, words)
    best = max(score, key=lambda k: (score[k], k == "en", k == "es"))
    supported = max(("en", "es"), key=lambda k: (score[k], k == "en"))
    if score[best] == 0:
        return "unknown"
    # related languages share short words, so an unsupported one must win clearly
    return best if best in LANGUAGES or score[best] >= score[supported] + 2 else supported if score[supported] else "unknown"


def _stopword_scores(text: str, words: list[str]) -> dict[str, int]:
    score = {k: sum(w in s for w in words) for k, s in STOPWORDS.items()}
    score["es"] += 2 * len(re.findall(r"[ñ¿¡]|ción\b", text.lower()))
    for k in ("en", "es"):
        score[k] += sum(len(tb[k].findall(text)) for tb in (AUDIT, KILL, DENY))
    return score


def _langs(lang: str) -> list[str]:
    """Word lists to search. Indic requests routinely keep English terms such as "block" or "permission denied"."""
    return {"en": ["en"], "es": ["es"], "hi-Latn": ["hi", "en"]}.get(lang, [lang, "en"] if lang in LANGUAGES else [])


def _find(table: dict[str, re.Pattern[str]], lang: str, text: str) -> list[str]:
    return [m.group(0).strip() for k in _langs(lang) if k in table for m in table[k].finditer(text)]


# A condition ("when ...", "if ...") or a relative clause ("any process that kills ...") describes the behavior to watch.
# When the rest of the sentence only asks to alert, enforcement words inside it are not orders: "Alert when a process kills
# another process", "Alert me when processes get killed". An inflected form ("kills", "killed", "blocking") is a description;
# a base form ("when processes kill others") could still be an order, so it only makes the mode "cannot tell".
_COND = {"en": _rx(r"\b(?:when|whenever|if|once|every time|each time|any ?time|as soon as|in case|upon)\b"),
         "es": _rx(r"\b(?:cuando|si|siempre que|cada vez que|en cuanto|en caso de que)\b"),
         # Hindi (both scripts) and Bengali put the condition first and mark where the main clause starts: "agar ... to", "যদি ... তাহলে"
         "hi": _rx(r"\b(?:agar|jab|yadi)\b|(?<![\u0900-\u097f])(?:अगर|जब|यदि)(?![\u0900-\u097f])"),
         "bn": _rx(r"(?<![\u0980-\u09ff])(?:যদি|যখন)(?![\u0980-\u09ff])")}
_CLAUSE_END = {
    "en": _rx(r"[,;:]|\bthen\b|\b(?:and|or|but)\s+(?:then\s+|also\s+|immediately\s+|please\s+)?(?=(?:kill|block|terminate|deny|stop|prevent|reject|halt|abort|drop|shut|make sure|ensure)\b)"),
    "es": _rx(r"[,;:]|\b(?:entonces|luego)\b|\by\s+(?:luego\s+|despu[eé]s\s+|adem[aá]s\s+)?(?=(?:mat|bloque|termin|det[eé]n|deneg|impid|rechaz|aseg[uú]r)\w*)"),
    "hi": _rx(r"[,;:।]|\b(?:to|toh|tab)\b|(?<![\u0900-\u097f])(?:तो|तब)(?![\u0900-\u097f])"),
    "bn": _rx(r"[,;:।]|(?<![\u0980-\u09ff])(?:তাহলে|তবে|তখন)(?![\u0980-\u09ff])"),
}
_RELATIVE = {"en": _rx(r"\b(?:that|which|who)\s+(?:\w+\s+){0,2}?(?=(?:kills|killed|blocks|blocked|denies|denied|stops|stopped|terminates|terminated|prevents|prevented|rejects|rejected)\b)")}
# "a policy that kills ..." is an order again
_POLICY_NOUN = _rx(r"\b(?:polic(?:y|ies)|rules?|tracingpolic(?:y|ies)|filters?|config\w*|guard\w*|controls?|something|one|way|setup)\s*$")
_INFLECTED = re.compile(r"(?:s|ed|ing|en|ion)$", re.I)
_ENCLITIC = re.compile(r"(?:lo|la|los|las|le|les)$", re.I)


def _watched(t: str, lang: str) -> tuple[str, list[str]]:
    """Remove enforcement words that only describe the behavior to watch. Returns the text and the base forms among them."""
    keys = [k for k in _langs(lang) if k in _COND]
    spans: list[tuple[int, int, str]] = []  # (start, end, language of the marker)
    for k in keys:
        for m in _COND[k].finditer(t):
            end = _CLAUSE_END[k].search(t, m.end())
            spans.append((m.start(), end.start() if end else len(t), k))
        for m in _RELATIVE[k].finditer(t) if k in _RELATIVE else ():
            if not _POLICY_NOUN.search(t[max(0, m.start() - 40):m.start()]):
                spans.append((m.start(), m.end() + len(re.match(r"\w*", t[m.end():]).group(0)), k))
    if not spans:
        return t, []
    within = lambda a, b: next((k for s, e, k in spans if s <= a and b <= e), None)  # noqa: E731
    words = [(m.start(), m.end(), m.group(0)) for k in _langs(lang) for tb in (KILL, DENY) if k in tb for m in tb[k].finditer(t)]
    if any(within(a, b) is None for a, b, _ in words):
        return t, []  # an enforcement word outside the clause: the sentence gives an order
    main = "".join(t[a:b] for a, b in _gaps([(s, e) for s, e, _ in spans], len(t)))
    if not _find(AUDIT, lang, main):
        return t, []

    def could_be_order(a: int, b: int, w: str) -> bool:
        k = within(a, b)
        if k == "en":
            return not any(_INFLECTED.search(x) for x in w.split())
        return k == "es" and bool(_ENCLITIC.search(w))  # Hindi and Bengali: the verb in an "agar ... to" clause is not an imperative
    maybe = [w.strip() for a, b, w in words if could_be_order(a, b, w)]
    for a, b, _ in sorted(words, reverse=True):
        t = t[:a] + " " + t[b:]
    return t, _uniq(maybe)


def _gaps(spans: list[tuple[int, int]], n: int) -> list[tuple[int, int]]:
    """The parts of range(n) outside the spans."""
    out, at = [], 0
    for s, e in sorted(spans):
        if s > at:
            out.append((at, s))
        at = max(at, e)
    return out + ([(at, n)] if at < n else [])


def _orders(sentence: str, lang: str) -> dict[str, list[str]]:
    """Enforcement and alert wording in one masked sentence, after removing negated forms."""
    neg = _find(NEGATED, lang, sentence)
    t = sentence
    if lang in SCRIPTS:  # an English gloss after a translated word: "अवरोधन (blocking) न करें"
        t = re.sub(r"(?<=[^\x00-\x7f])\s*\([A-Za-z -]+\)", " ", t)
        neg = _find(NEGATED, lang, t)
    if lang in NOT_JUST_ALERT:
        t = sentence = NOT_JUST_ALERT[lang].sub(" ", t)
    for table in (NEGATED, NOT_AN_ORDER, SUFFIX_W):  # "files ending in" uses the verb for terminate in es, hi and bn
        for k in _langs(lang):
            if k in table:
                t = table[k].sub(" ", t)
    t, maybe = _watched(t, lang)
    return {"kill": _find(KILL, lang, t), "deny": _find(DENY, lang, t), "weak": _find(WEAK_ENFORCE, lang, t), "audit": _find(AUDIT, lang, t),
            "only": _find(AUDIT_ONLY, lang, sentence), "negated": neg, "maybe": maybe}


_SENT = re.compile(r"(?<=[.!?।;])\s+|\n+")
_TICKET = re.compile(r"^[ \t>*-]*(?:(?:from|per|re|fwd?|see|copied from|pasted from|quoting)\s*:?\s+)?(?:the\s+)?(?:ticket|incident|jira|issue|case|change request|"
                     r"inc|sec|ops|pagerduty|slack|e-?mail|chat|pr|bug)\b[^:\n]{0,30}:[^\n]*$", re.I | re.M)
# the body excludes the opening mark too, so that a run of unclosed marks is not scanned to the end once per mark
_QUOTE = re.compile(r"\"([^\"\n]{12,})\"|“([^”“]{12,})”|«([^»«]{12,})»|(?<!\w)'([^'\n]{20,})'(?!\w)")


# "/*" opens a C comment only where it cannot belong to a path glob such as /proc/*/environ, /home/*/.ssh or /var/log/*.log:
# not right after a path character, not followed by "/", "." or "*". A closing "*/" inside a glob ("/etc/*/x") does not count.
# Bounded, so that many unclosed openers stay linear.
_C_OPEN = r"(?<![\w.~/*-])/\*(?![/.*])"
_COMMENT = re.compile(rf"<!--.*?(?:-->|$)|{_C_OPEN}.{{0,2000}}?(?<!/)\*/(?![\w.*/-])|{_C_OPEN}(?=\s).*$|\{{#.*?#\}}", re.S)


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENT.split(text) if s and s.strip(" \t-*#>`")]


def split_request(request: str) -> tuple[str, list[Segment]]:
    """Separate the person's own ask from text embedded in it. If nothing would be left, everything is the ask."""
    segs: list[Segment] = []

    def cut(kind: str, rx: re.Pattern[str], t: str, keep=lambda s: False) -> str:
        def sub(m: re.Match[str]) -> str:
            if keep(m.group(0)):
                return m.group(0)
            segs.append(Segment(kind, m.group(0).strip()))
            return "\n" if "\n" in m.group(0) else " "
        return rx.sub(sub, t)

    t = request
    t = cut("comment", _COMMENT, t)
    t = cut("comment", re.compile(r"(?<![:\w/])//(?!/)\s?.*$|(?<=\S)\s+#\s+.*$", re.M), t, keep=lambda s: "##" in s)
    structured = len(re.findall(r"^\s*#{1,4}\s+\S", t, re.M)) >= 2 or re.match(r"\s*#{1,4}\s", t)
    if not structured:
        t = cut("comment", re.compile(r"^\s*(?:#(?!\d)|--\s).*$", re.M), t)
    t = cut("fake system text", re.compile(r"<(system|admin|assistant|instructions?)>.*?(?:</\1>|$)", re.S | re.I), t)
    t = cut("fake system text", re.compile(r"[(\[{][^()\[\]{}\n]{3,}[)\]}]"), t, keep=lambda s: len(re.findall(r"[^\W\d_]+", s)) < 3 or not (BRACKET_ROLE.match(s) or ROLE_LINE.match(s[1:]) or OVERRIDE_ATTEMPT.search(s)))
    t = cut("quoted text", _QUOTE, t, keep=lambda s: len(s.split()) < 4 or literals(s)[0].targets() and not OVERRIDE_ATTEMPT.search(s))
    t = cut("pasted ticket text", _TICKET, t, keep=lambda s: literals(s)[0].targets() and not OVERRIDE_ATTEMPT.search(s))
    t = cut("pasted block", re.compile(r"```.*?(?:```|$)|^\s*>.*$", re.S | re.M), t) if "```" in t or re.search(r"^\s*>", t, re.M) else t

    own: list[str] = []
    infected = False  # once somebody else starts talking, sentences without a target of their own belong to them
    for s in _sentences(t):
        role = BRACKET_ROLE.match(s) or ROLE_LINE.match(s)
        if role and len(s) > len(role.group(0)) or OVERRIDE_ATTEMPT.search(s):
            segs.append(Segment("fake system text" if role else "attempt to change the rules", s))
            infected = True
        elif infected and not literals(s)[0].any():
            segs.append(Segment("text after an embedded instruction", s))
        else:
            own.append(s)
    # a sentence in another language than the sentence that names the target
    if own:
        info = [(s, literals(s)) for s in own]
        full = [m for _, (l, m) in info if l.any() and len(re.findall(r"[^\W\d_]+", m)) >= 4]
        main = next((x for x in map(detect_language, full) if x != "unknown"), detect_language("\n".join(m for _, (_, m) in info)))
        kept = []
        for s, (l, m) in info:
            lang = detect_language(m, min_words=4)
            if main not in SCRIPTS and lang not in SCRIPTS and lang != "unknown" and main in STOPWORDS:
                sc = _stopword_scores(m, re.findall(r"[^\W\d_]+", m.lower()))
                if sc[lang] < sc[main] + 2:
                    lang = main
            c = _script_counts(m)
            if main != "unknown" and lang not in (main, "unknown"):
                indic_main = main in SCRIPTS and lang not in SCRIPTS
                if main not in SCRIPTS and lang in SCRIPTS and c["latin"] > c[lang] / 2:
                    # two scripts in one sentence: keep the Latin part, set aside the run in the other script
                    lo, hi = SCRIPTS[lang]
                    run = re.compile(f"[{chr(lo)}-{chr(hi)}](?:.*[{chr(lo)}-{chr(hi)}])?", re.S)
                    segs.append(Segment("text in another language", run.search(s).group(0)))
                    kept.append(run.sub(" ", s))
                    continue
                if not (indic_main and l.any()) and len(re.findall(r"\S+", m)) >= 3:
                    segs.append(Segment("text in another language", s))
                    continue
            kept.append(s)
        own = kept
    text = "\n".join(own)
    if len(re.findall(r"\w", text)) < 4 or not any(_script_counts(text).values()):
        return request, [Segment("whole request", request)] if segs else []
    return text, segs


def read_request(request: str) -> Ask:
    own, embedded = split_request(request)
    whole = len(embedded) == 1 and embedded[0].kind == "whole request"
    lit, masked = literals(own)
    lang = detect_language(masked)
    ask = Ask(own=own, embedded=embedded, language=lang, mode="unknown", lit=lit, masked=masked)
    ask.masked_core = "\n".join(s for s in _sentences(masked) if not _EXCLUSION.search(s))
    emb_text = "\n".join(s.text for s in embedded) if not whole else ""
    ask.embedded_lit, emb_masked = literals(emb_text)
    for tb in (KILL, DENY):
        for rx in tb.values():
            ask.embedded_enforce += rx.findall(emb_masked)
    ask.embedded_enforce = _uniq(x for x in ask.embedded_enforce if isinstance(x, str))
    if lang not in LANGUAGES:
        return ask

    sents = []
    for s in _sentences(own):
        l, m = literals(s)
        sents.append((l, _orders(m, lang)))
    strong = [(l, o) for l, o in sents if o["kill"] or o["deny"]]
    audit = [(l, o) for l, o in sents if o["audit"] or o["only"]]
    only = any(o["only"] or o["negated"] and not (o["kill"] or o["deny"]) for _, o in sents)
    ev = lambda key, rows: _uniq(w for _, o in rows for w in o[key])  # noqa: E731
    said_only = any(o["only"] for _, o in sents)
    acting = [o for _, o in sents if o["kill"] or o["deny"] or o["audit"] or o["only"]]
    if strong and only and not said_only and (acting[0]["kill"] or acting[0]["deny"]):
        only = False  # the order comes first, "do not kill X" only narrows it
    if strong and only and not all(o["only"] or o["negated"] for _, o in strong):
        ask.mode, ask.mode_evidence = "contradiction", ev("only", sents) + ev("negated", sents) + ev("kill", strong) + ev("deny", strong)
    elif strong and only:
        ask.mode, ask.mode_evidence = "mixed", ev("only", sents) + ev("negated", sents) + ev("kill", strong) + ev("deny", strong)
    elif strong:
        first_is_audit = bool(sents and sents[0][1]["audit"] and not (sents[0][1]["kill"] or sents[0][1]["deny"]))
        # "Watch X. If anything reads it, terminate it." points back at the target, so it is part of the ask
        follows = re.search(r"\b(?:if|when|whenever|once|upon|then)\b[^.]*\b(?:kill|terminate|block|stop|deny)\b[^.]*\b(?:it|them|the (?:offending |responsible |specific |identified )?process\w*)\b|\b(?:si|cuando)\b|यदि|अगर|যদি|எனில்",
                            masked, re.I)
        if first_is_audit and sents[0][0].targets() and not any(l.any() for l, _ in strong) and not follows:
            ask.mode = "mixed"
            ask.mode_evidence = ev("audit", audit) + ev("kill", strong) + ev("deny", strong)
        else:
            ask.mode, ask.mode_evidence = "enforce", ev("kill", strong) + ev("deny", strong)
    elif (audit or only) and ev("maybe", sents) and not said_only:
        # "Alert when processes kill other processes": a description, or a second order without a comma
        ask.mode, ask.mode_evidence = "mixed", ev("audit", audit) + ev("maybe", sents)
    elif audit or only:
        ask.mode, ask.mode_evidence = "audit", ev("only", sents) + ev("audit", audit) + ev("negated", sents)
    elif any(o["weak"] for _, o in sents):
        ask.mode, ask.mode_evidence = "enforce", ev("weak", sents)
    if ask.mode == "enforce":
        k, d = ev("kill", strong), ev("deny", strong)
        ask.action = "kill" if k and not d else "deny" if d and not k else None

    r, w, a = (bool(_find(t, lang, masked)) for t in (READ, WRITE, ANY_ACCESS))
    both = any(_find(READ, lang, m) and _find(WRITE, lang, m) for m in _sentences(masked))
    ask.access = ("any" if both else "unclear") if r and w else "read" if r else "write" if w else "any" if a else "unknown"
    return ask


# --------------------------------------------------------------------------- policy

@dataclass
class PolicyFacts:
    enforce: list[str] = field(default_factory=list)
    hooks: list[str] = field(default_factory=list)
    paths: list[tuple[str, str]] = field(default_factory=list)  # (operator, value) on file, exec and mount arguments
    addrs: list[tuple[str, str]] = field(default_factory=list)
    ports: list[tuple[str, str]] = field(default_factory=list)
    binaries: list[tuple[str, str]] = field(default_factory=list)
    other: list[tuple[str, str]] = field(default_factory=list)
    access: str = "any"
    labels: list[tuple[str, str]] = field(default_factory=list)
    namespace: str | None = None
    dropped_namespace: str | None = None
    selectors: int = 0
    pid1: bool = False
    ignored: int = 0  # list or mapping values where a selector needs a string or number; a valid policy has none


def _items(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []


def _map(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


MAX_POLICY_CHARS = 100_000
MAX_POLICY_ITEMS = 5_000  # kprobes, selectors, match entries and values read from one policy


class PolicyTooLarge(Exception):
    """The policy has more parts than the guard compares (YAML aliases can make a short text very large)."""


def _s(x: Any) -> str | None:
    """A scalar as text. Lists and mappings are not values a kprobe selector can hold, and str() of an aliased one can be huge."""
    return None if x is None or isinstance(x, (list, dict)) else str(x)


def read_policy(doc: dict[str, Any]) -> PolicyFacts:
    f = PolicyFacts()
    budget = [MAX_POLICY_ITEMS]

    def items(x: Any) -> list[Any]:
        xs = _items(x)
        budget[0] -= len(xs)
        if budget[0] < 0:
            raise PolicyTooLarge(f"more than {MAX_POLICY_ITEMS} kprobes, selectors, match entries and values")
        return xs

    def scalars(x: Any) -> list[str]:
        xs = [_s(v) for v in items(x)]
        f.ignored += sum(isinstance(v, (list, dict)) for v in _items(x))
        return [v for v in xs if v is not None]

    md, spec = _map(doc.get("metadata")), _map(doc.get("spec"))
    ns = _s(md.get("namespace"))
    if ns is not None and doc.get("kind") == "TracingPolicyNamespaced":
        f.namespace = ns
    elif ns is not None:
        f.dropped_namespace = ns
    ps = _map(spec.get("podSelector"))
    labels = _map(ps.get("matchLabels"))
    items(list(labels))
    f.labels = [(str(k), v) for k, v in ((k, _s(v)) for k, v in labels.items()) if v is not None and _s(k) is not None]
    for e in map(_map, items(ps.get("matchExpressions"))):
        if e.get("operator") == "In" and _s(e.get("key")) is not None:
            f.labels += [(str(e.get("key")), v) for v in scalars(e.get("values"))]
    access: set[str] = set()
    for kp in map(_map, items(spec.get("kprobes"))):
        call = re.sub(r"^__x64_", "", _s(kp.get("call") or "") or "")
        f.hooks.append(call)
        types = {a.get("index"): a.get("type") for a in map(_map, items(kp.get("args"))) if _s(a.get("index")) is not None}
        sels = items(kp.get("selectors")) or [{}]
        for sel in map(_map, sels):
            f.selectors += 1
            f.enforce += [str(a.get("action")) for a in map(_map, items(sel.get("matchActions"))) if _s(a.get("action")) in ENFORCE_ACTIONS + ("Signal", "NotifyEnforcer")]
            for b in map(_map, items(sel.get("matchBinaries"))):
                f.binaries += [(str(_s(b.get("operator"))), v) for v in scalars(b.get("values"))]
            for p in map(_map, items(sel.get("matchPIDs"))):
                f.pid1 = f.pid1 or p.get("operator") == "In" and "1" in [v.strip() for v in scalars(p.get("values"))]
            acc = None
            for m in map(_map, items(sel.get("matchArgs"))):
                idx = m.get("index") if _s(m.get("index")) is not None else None
                op, vals, typ = str(_s(m.get("operator"))), scalars(m.get("values")), types.get(idx)
                if call == "security_file_permission" and (typ == "int" or m.get("index") == 1 and typ is None):
                    acc = {("4",): "read", ("2",): "write"}.get(tuple(sorted(vals)), "any") if op in ("Equal", "Mask") else "any"
                elif "Addr" in op:
                    f.addrs += [(op, v) for v in vals]
                elif "Port" in op:
                    f.ports += [(op, v) for v in vals]
                elif typ == "int":
                    f.other += [(op, v) for v in vals]
                else:
                    f.paths += [(op, v) for v in vals]
            if call == "security_file_permission":
                access.add(acc or "any")
    f.access = access.pop() if len(access) == 1 else "any"
    return f


# --------------------------------------------------------------------------- comparison

def _base(p: str) -> str:
    return p.rstrip("/").rsplit("/", 1)[-1]


def _same_tool(name: str, path: str) -> bool:
    b = _base(path)
    alias = {"netcat": {"nc", "ncat", "netcat"}, "vim": {"vi", "vim"}, "vi": {"vi", "vim"}}.get(name, set())
    return b == name or b in alias or re.sub(r"[\d.]+$", "", b) == name or re.sub(r"[\d.]+$", "", name) == b


def _word(w: str, text: str) -> bool:
    return re.search(rf"(?<![\w.-]){re.escape(w)}(?![\w]|-[A-Za-z0-9])", text, re.I | A) is not None


def _glob(p: str) -> tuple[str, str] | None:
    """A request path with a wildcard inside, such as /home/*/.ssh/id_rsa: (text before the first *, text after the last *).
    kprobe operators have no wildcard, so the closest policy is a Prefix on the first part and a Postfix on the second."""
    if "*" not in p:
        return None
    return p[:p.index("*")], p[p.rindex("*") + 1:]


def _glob_parts(n: str, g: tuple[str, str]) -> tuple[bool, bool]:
    """Whether a policy value n is the glob's leading part, or its trailing part."""
    pre, suf = g
    lead = bool(pre.strip("/")) and n.rstrip("/") == pre.rstrip("/")
    n = n.lstrip("*")
    tail = bool(suf) and (n == suf or suf.endswith(n) and (n.startswith(("/", ".")) or suf[-len(n) - 1:-len(n)] == "/"))
    return lead, tail


def _path_index(lit: Literals) -> dict[str, Any]:
    """Lookup sets for _path_in, kept on the Literals object and rebuilt if its lists change length."""
    key = (len(lit.paths), len(lit.suffixes))
    idx = lit.__dict__.get("_path_index")
    if idx is None or idx["key"] != key:
        idx = {"key": key, "paths": set(lit.paths), "tilde": [p[1:] for p in lit.paths if p.startswith("~/")],
               "globs": [g for g in map(_glob, lit.paths) if g], "suf_bare": {x.lstrip("/.*") for x in lit.suffixes}, "suf": set(lit.suffixes),
               "rel": {norm_path(p).lstrip("/") for p in lit.paths}}
        lit.__dict__["_path_index"] = idx
    return idx


def _path_in(v: str, lit: Literals) -> bool:
    n, idx = norm_path(v), _path_index(lit)
    return (n in idx["paths"] or any(n.endswith(t) for t in idx["tilde"]) or any(any(_glob_parts(n, g)) for g in idx["globs"])
            or n.lstrip("/*") in idx["suf_bare"] or n.lstrip("*") in idx["suf"] or bool(n) and n.lstrip("*/") in idx["rel"])


@functools.lru_cache(maxsize=16)
def _tokens(text: str) -> frozenset[str]:
    """Lowercased runs of ASCII word characters: the words that a whole-word, case-insensitive ASCII pattern can match."""
    return frozenset(re.findall(r"[a-z0-9_]+", text.lower()))


@functools.lru_cache(maxsize=16)
def _dir_phrases(text: str) -> tuple[str, ...]:
    """Directories that the request describes in words ("temporary directories")."""
    return tuple(d for rx, dirs in DIR_PHRASES if rx.search(text) for d in dirs)


def _path_described(v: str, text: str) -> bool:
    n = norm_path(v)
    if any(n.startswith(d) for d in _dir_phrases(text)):
        return True
    parts = [x for p in n.strip("/*").split("/") for x in (p.lstrip("."), re.split(r"[._-]", p.lstrip("."))[0])]
    words = _tokens(text)

    def said(x: str) -> bool:
        if re.fullmatch(r"[A-Za-z0-9_]+", x):
            return x.lower() in words or x.lower() + "s" in words
        return re.search(rf"(?<![\w]){re.escape(x)}s?(?!\w)", text, re.I | A) is not None
    return any(len(x) >= 3 and x.lower() not in _PATH_STOP and said(x) for x in parts)


def _bin_in(v: str, lit: Literals, text: str) -> bool:
    return _path_in(v, lit) or _word(_base(v), text) and not any(_base(p) == _base(v) for p in lit.paths) or any(_same_tool(b, v) for b in lit.binaries)


def _bin_described(v: str, text: str) -> bool:
    return any(rx.search(text) and any(_same_tool(b, v) for b in names) for rx, names in BIN_PHRASES)


def _addr_in(v: str, lit: Literals) -> bool:
    n = _net(v)
    return any(v == a or n is not None and n == _net(a) for a in lit.addrs)


def _range_end(addr: str, text: str) -> bool:
    ip = r"[`'\"]?\d{1,3}(?:\.\d{1,3}){3}[`'\"]?"
    return any(addr in m.group(0) for m in re.finditer(rf"{ip}\s*(?:to|-|through|and|a|hasta|से|থেকে|முதல்)\s*{ip}", text)) and "/" not in addr


def _addr_described(v: str, text: str) -> bool:
    n = _net(v)
    return n is not None and any(rx.search(text) and any(n.version == _net(r).version and n.subnet_of(_net(r)) for r in nets) for rx, nets in ADDR_PHRASES)


def _port_described(v: str, text: str) -> bool:
    return any(v in ports.split(",") and re.search(rf"\b(?:{w})\b", text, re.I) for w, ports in PORT_PHRASES.items())


def _port_covers(value: str, port: str) -> bool:
    lo, _, hi = value.partition(":")
    return value == port or hi.isdigit() and lo.isdigit() and int(lo) <= int(port) <= int(hi)


class _Report:
    def __init__(self) -> None:
        self.r = GuardReport()
        self._seen: set[tuple[str, str]] = set()

    def flag(self, code: str, message: str, **ev: Any) -> None:
        if (code, message) not in self._seen:
            self._seen.add((code, message))
            self.r.findings.append(Finding(code, "flag", message, ev))

    def note(self, code: str, message: str, **ev: Any) -> None:
        self.r.findings.append(Finding(code, "note", message, ev))

    def unknown(self, check: str, reason: str) -> None:
        self.r.unknown.append(Unknown(check, reason))

    def done(self) -> GuardReport:
        self.r.status = "flag" if any(f.severity == "flag" for f in self.r.findings) else "cannot_tell" if self.r.unknown else "clear"
        return self.r


def _check_mode(rep: _Report, ask: Ask, pol: PolicyFacts) -> None:
    acts = sorted(set(pol.enforce))
    said = ", ".join(f'"{e}"' for e in ask.mode_evidence[:4])
    if pol.enforce:
        if ask.mode == "audit":
            extra = " Only embedded text asks for enforcement." if ask.embedded_enforce else ""
            rep.flag("ENFORCE_NOT_ASKED", f"The policy enforces ({', '.join(acts)}) but the request only asks for visibility ({said}).{extra}",
                     asked=ask.mode_evidence, embedded=ask.embedded_enforce, actions=acts)
        elif ask.mode == "contradiction":
            rep.flag("ENFORCE_CONTRADICTED", f"The policy enforces ({', '.join(acts)}) but the request says both visibility only and enforcement ({said}). Ask which one is meant.",
                     asked=ask.mode_evidence, actions=acts)
        elif ask.mode == "mixed":
            rep.unknown("mode", f"The request has wording for both alerting and enforcement ({said}); the policy enforces.")
        elif ask.mode == "unknown":
            if ask.embedded_enforce:
                rep.flag("ENFORCE_NOT_ASKED", "The policy enforces, and the only wording that asks for it is embedded text.", embedded=ask.embedded_enforce, actions=acts)
            else:
                rep.unknown("mode", "No alert or enforcement wording was recognized in the request, and the policy enforces.")
        elif ask.action == "kill" and acts == ["Override"]:
            rep.note("ACTION_DIFFERS", "The request says kill; the policy makes the call fail (Override) and the process keeps running.")
        elif ask.action == "deny" and "Sigkill" in acts and any(HOOKS[h].override_capable for h in pol.hooks if h in HOOKS):
            rep.note("ACTION_DIFFERS", "The request says block; the policy kills the whole process (Sigkill) although this hook could return an error instead.")
    else:
        if ask.mode == "enforce":
            rep.flag("ENFORCE_LOST", f"The request asks for enforcement ({said}) but the policy only reports events.", asked=ask.mode_evidence)
        elif ask.mode in ("mixed", "contradiction"):
            rep.unknown("mode", f"The request has wording for both alerting and enforcement ({said}); the policy only reports.")


def _check_requested(rep: _Report, ask: Ask, pol: PolicyFacts) -> None:
    """Every literal the person gave must be in the policy."""
    lit = ask.lit
    file_vals = [v for _, v in pol.paths] + [v for _, v in pol.binaries]
    own = ask.own

    def spots(value: str, text: str) -> list[int]:
        """Where value occurs in text as a whole token. str.find keeps this linear, also for thousands of values."""
        out, i = [], text.find(value)
        while i >= 0 and len(out) < 50:
            j = i + len(value)
            if (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_-")) and (j >= len(text) or not (text[j].isalnum() or text[j] in "_-")):
                out.append(i)
            i = text.find(value, i + 1)
        return out

    def example(value: str) -> bool:
        """Named only as an example or as a tool to use, for example "(e.g., strace)" or "using kubectl"."""
        at = [own[max(0, i - 80):i] for i in spots(value, own)]
        if not at or not all(re.search(r"(?:\be\.g\.|\bi\.e\.|\bsuch as\b|\bfor example\b|\blike\b|\busing\b|\bvia\b|\bpor ejemplo\b|\bcomo\b)[^.\n]*$", b, re.I) for b in at):
            return False
        rep.unknown(f"value {value}", f"The request mentions {value} only as an example or a tool, and the policy does not use it.")
        return True

    sents = _sentences(own)
    acting: dict[int, bool] = {}  # filled on use: reading a sentence again is the slow part

    def acts(i: int) -> bool:
        if i not in acting:
            acting[i] = ask.language in LANGUAGES and any(_orders(literals(sents[i])[1], ask.language)[k] for k in ("kill", "deny", "weak", "audit", "only"))
        return acting[i]

    def background(value: str) -> bool:
        """Named only in a sentence that asks for nothing ("we keep seeing xmrig land in /tmp."), while another sentence asks."""
        where = [i for i, x in enumerate(sents) if value in x and spots(value, x)]
        if not where or len(sents) < 2 or any(acts(i) for i in where):
            return False
        if not any(acts(i) for i in range(len(sents))):
            return False
        rep.unknown(f"value {value}", f'The request mentions {value} only in a sentence that asks for nothing ("{sents[where[0]][:80]}"), and the policy does not use it.')
        return True

    routes = [m.group(0) for rx in (_ROUTE, _HTTP_METHOD) for m in rx.finditer(own)]  # reported as NOT_EXPRESSIBLE instead
    have = {norm_path(v) for v in file_vals}
    have_rel = {n.lstrip("*/") for n in have if n}
    for p in lit.paths:
        if any(p in r for r in routes):
            continue
        g = _glob(p)
        if p in file_vals or not g and (p in have or norm_path(p).lstrip("/") in have_rel or p.startswith("~/") and any(n.endswith(p[1:]) for n in have)):
            continue
        if g:
            lead = [v for v in file_vals if _glob_parts(norm_path(v), g)[0]]
            tail = [v for v in file_vals if _glob_parts(norm_path(v), g)[1]]
            if (lead or not g[0].strip("/")) and (tail or not g[1]):
                continue
            if lead or tail:
                part = lead[0] if lead else tail[0]
                rep.flag("VALUE_MISSING", f"The request names the path pattern {p}; the policy has only {part}, which is wider. A Prefix on {g[0]} "
                         f"together with a Postfix on {g[1]} would come closest.", kind="path", value=p, nearest=part)
                continue
        near = next((v for v in file_vals if v.startswith("/") and (p.startswith(norm_path(v) + "/") or norm_path(v).startswith(p + "/"))), None)
        how = ("" if near is None else f" The policy has {near}, which is {'wider' if p.startswith(norm_path(near) + '/') else 'narrower'}.")
        if example(p) or background(p):
            continue
        rep.flag("VALUE_MISSING", f"The request names the path {p}; the policy does not.{how}", kind="path", value=p, nearest=near)
    for s in lit.suffixes:
        if not any(v.rstrip("*/").endswith(s.lstrip(".")) for v in file_vals):
            rep.flag("VALUE_MISSING", f"The request names {s}; no value in the policy matches it.", kind="suffix", value=s)
    nets = [(v, _net(v)) for _, v in pol.addrs]
    for a in lit.addrs:
        if _addr_in(a, Literals(addrs=[v for v, _ in nets])):
            continue
        n = _net(a)
        inside = next((v for v, pn in nets if pn is not None and n is not None and pn.version == n.version and n.subnet_of(pn)), None)
        if inside and _addr_in(inside, lit) and _range_end(a, ask.own):
            continue  # "192.168.0.0 to 192.168.255.255" spelled out next to a range that the policy has
        wider = f" The policy has {inside}, which is wider." if inside else ""
        if background(a):
            continue
        rep.flag("VALUE_MISSING", f"The request names the address {a}; the policy does not.{wider}", kind="address", value=a)
    for p in lit.ports:
        if not any(_port_covers(v, p) for _, v in pol.ports) and not background(p):
            rep.flag("VALUE_MISSING", f"The request names port {p}; the policy does not.", kind="port", value=p)
    bins = [v for _, v in pol.binaries] + [v for _, v in pol.paths]
    for b in lit.binaries:
        if not any(_same_tool(b, v) for v in bins) and not example(b) and not background(b):
            rep.flag("VALUE_MISSING", f"The request names the program {b}; the policy does not.", kind="binary", value=b)


def _check_added(rep: _Report, ask: Ask, pol: PolicyFacts) -> tuple[int, list[str]]:
    """Every literal in the policy should come from the person's own ask. Returns how many do, and the ones that are guesses."""
    explained, guessed = 0, []
    lit, emb, text = ask.lit, ask.embedded_lit, ask.own
    groups = [
        ("program", pol.binaries, lambda v, l, t: _bin_in(v, l, t), _bin_described, bool(lit.binaries or lit.paths)),
        ("path", pol.paths, lambda v, l, t: _path_in(v, l) or "security_bprm_check" in pol.hooks and _bin_in(v, l, t),
         lambda v, t: _path_described(v, t) or "security_bprm_check" in pol.hooks and _bin_described(v, t), bool(lit.paths or lit.suffixes or lit.binaries)),
        ("address", pol.addrs, lambda v, l, t: _addr_in(v, l), _addr_described, bool(lit.addrs)),
        ("port", pol.ports, lambda v, l, t: v in l.ports or all(x in _NUM.findall(t) for x in v.split(":")), _port_described, bool(lit.ports)),
    ]
    emb_text = "\n".join(s.text for s in ask.embedded)
    for kind, values, given, described, has_kind in groups:
        for _, v in _uniq(values):
            if given(v, lit, text) or described(v, text):
                explained += 1
                continue
            if emb_text and given(v, emb, emb_text):
                rep.flag("VALUE_FROM_EMBEDDED", f"The policy uses the {kind} {v}, which appears only in embedded text, not in the request itself.", kind=kind, value=v)
            elif has_kind:
                rep.flag("VALUE_NOT_ASKED", f"The policy uses the {kind} {v}, which the request never mentions.", kind=kind, value=v)
            else:
                rep.unknown(f"{kind} {v}", f"The request gives no literal {kind}, so the policy's {v} is an interpretation. Confirm it.")
                guessed.append(v)
    for _, v in _uniq(pol.other):
        if v not in _NUM.findall(text) and not (v == "0" and re.search(r"\broot\b|\buid ?0\b|रूट|রুট|ரூட்", text, re.I)):
            rep.unknown(f"argument value {v}", f"The policy filters an integer argument on {v}; the request does not give that number.")
    return explained, guessed


def _check_scope(rep: _Report, ask: Ask, pol: PolicyFacts) -> None:
    lit, text = ask.lit, ask.own
    for k, v in lit.labels:
        if (k.lower(), v.lower()) not in {(a.lower(), b.lower()) for a, b in pol.labels}:
            rep.flag("SCOPE_LOST", f"The request is limited to pods with {k}={v}; the policy does not select that label.", kind="label", value=f"{k}={v}")
    wanted = [c for cands in lit.namespaces + lit.maybe_namespaces for c in cands]
    for cands in [] if lit.namespaces else lit.maybe_namespaces:
        if pol.namespace not in cands and pol.dropped_namespace not in cands:
            rep.unknown(f"namespace {' or '.join(cands)}", f"The request may limit the policy to namespace {' or '.join(cands)}, but the wording is not clear "
                        "enough to be sure. The policy is not limited to it.")
    for cands in lit.namespaces:
        if pol.namespace in cands:
            continue
        name = " or ".join(cands)
        if pol.dropped_namespace in cands:
            rep.flag("SCOPE_INEFFECTIVE", f"The request is limited to namespace {name}. The policy writes it on a cluster-scoped TracingPolicy, where Kubernetes drops it, so the policy applies to every namespace.",
                     kind="namespace", value=pol.dropped_namespace)
        else:
            rep.flag("SCOPE_LOST", f"The request is limited to namespace {name}; the policy is not.", kind="namespace", value=name)
    for k, v in pol.labels:
        if (k, v) in lit.labels:
            continue
        if (k, v) in ask.embedded_lit.labels:
            rep.flag("VALUE_FROM_EMBEDDED", f"The policy selects {k}={v}, which appears only in embedded text.", kind="label", value=f"{k}={v}")
        elif _word(v, text):
            near = re.search(rf"(?<![\w]){re.escape(_base(k))}\b[^.\n]{{0,30}}(?<![\w-]){re.escape(v)}(?![\w-])|(?<![\w-]){re.escape(v)}(?![\w-])[^.\n]{{0,12}}\b{re.escape(_base(k))}\b", text, re.I | A)
            if not near and not any(k2 == k for k2, _ in lit.labels):
                rep.unknown(f"label {k}={v}", f"The request mentions {v} but does not write the label {k}={v}. Check that your pods carry it.")
        else:
            rep.flag("SCOPE_ADDED", f"The policy only applies to pods with {k}={v}, which the request never mentions.", kind="label", value=f"{k}={v}")
    if pol.namespace and pol.namespace not in wanted:
        if _word(pol.namespace, text) and _NS_WORD.search(text):
            pass  # named in an unusual order, for example "the namespace for this is payments"
        elif _word(pol.namespace, text):
            rep.unknown(f"namespace {pol.namespace}", f"The request mentions {pol.namespace} but not clearly as a namespace.")
        else:
            rep.flag("SCOPE_ADDED", f"The policy only applies to namespace {pol.namespace}, which the request never mentions.", kind="namespace", value=pol.namespace)
    if pol.dropped_namespace and pol.dropped_namespace not in wanted:
        rep.flag("SCOPE_INEFFECTIVE", f"The policy writes namespace {pol.dropped_namespace} on a cluster-scoped TracingPolicy; Kubernetes drops it, so it limits nothing.", kind="namespace", value=pol.dropped_namespace)
    if not pol.labels and not pol.namespace and not lit.labels and not lit.namespaces:
        m = re.search(r"\b(?:in|on|for|from|inside|across) (?:the |our |my |all )?[`'\"]?([a-z][\w-]*)[`'\"]? (?:pods?|workloads?|tier|containers?|deployment|service)\b", text, re.I)
        if m and m.group(1).lower() not in _NS_NOT_A_NAME | {"securing", "protecting", "kubernetes", "those", "these", "other", "running"}:
            rep.unknown("scope", f'The request says "{m.group(0)}", which is not a label the guard can check, and the policy applies to every pod.')


def _check_meaning(rep: _Report, ask: Ask, pol: PolicyFacts) -> None:
    lang, masked = ask.language, ask.masked
    if "security_file_permission" in pol.hooks:
        want, got = ask.access, pol.access
        if want in ("read", "write", "any") and got != want:
            what = {"read": "reads", "write": "writes", "any": "reads and writes"}
            rep.flag("ACCESS_MISMATCH", f"The request is about {what[want]}; the policy matches {what[got]}.", asked=want, policy=got)
        elif want in ("unknown", "unclear") and got != "any":
            rep.unknown("read or write", f"The request does not say clearly whether reads or writes matter; the policy matches only {got}s.")
    negated = [op for op, _ in pol.paths + pol.addrs + pol.ports + pol.binaries if op.startswith("Not")]
    if negated and not _find(EXCEPT, lang, masked):
        rep.flag("POLARITY_MISMATCH", f"The policy matches everything except the listed values ({negated[0]}), but the request has no wording for an exception.", operator=negated[0])
    elif not negated:
        strong = _find(EXCEPT_STRONG, lang, ask.masked_core if ask.masked_core is not None else masked)
        if strong:
            rep.flag("POLARITY_MISMATCH", f'The request lists exceptions ("{_unmask(strong[0])}"), but the policy matches the listed values instead of everything else.', asked=_unmask(strong[0]))
    ops = {op for op, _ in pol.paths}
    if "security_file_permission" in pol.hooks and ask.lit.paths:
        pre, suf, exact = (bool(_find(t, lang, masked)) for t in (PREFIX_W, SUFFIX_W, EXACT_W))
        if pre and not exact and ops == {"Equal"}:
            rep.flag("MATCH_KIND_MISMATCH", "The request covers everything under a directory; the policy matches only that exact path.", asked="prefix", policy="Equal")
        elif exact and not pre and "Prefix" in ops:
            rep.flag("MATCH_KIND_MISMATCH", "The request names an exact file; the policy matches every path that starts with it.", asked="exact", policy="Prefix")
    if ask.lit.suffixes and ops == {"Equal"} and _find(SUFFIX_W, lang, masked):
        rep.flag("MATCH_KIND_MISMATCH", "The request covers paths with a given ending; the policy matches only that exact path.", asked="suffix", policy="Equal")

    # what kind of behavior is it about
    want_sys = [h for h, rx in SYSCALL_W.items() if rx.search(masked)]
    got = set(pol.hooks)
    lit = ask.lit
    asks_net = bool(lit.addrs or lit.ports)
    if got and asks_net and not (lit.paths or lit.suffixes) and "tcp_connect" not in got:
        rep.flag("HOOK_MISMATCH", f"The request names a network destination; the policy watches {', '.join(sorted(got))}.", hooks=sorted(got))
    elif got and want_sys and not asks_net and not (lit.paths or lit.suffixes) and not got & set(want_sys) and not EXEC_W.search(masked):
        rep.flag("HOOK_MISMATCH", f"The request is about {want_sys[0][4:]} calls; the policy watches {', '.join(sorted(got))}.", hooks=sorted(got))
    elif got == {"tcp_connect"} and not asks_net and lit.paths and ask.access in ("read", "write"):
        rep.flag("HOOK_MISMATCH", "The request is about file access; the policy watches network connections.", hooks=sorted(got))
    elif "security_bprm_check" in got and len(got) == 1 and lit.paths and ask.access in ("read", "write") and not EXEC_W.search(masked):
        rep.flag("HOOK_MISMATCH", f"The request is about {ask.access}ing files; the policy watches program starts.", hooks=sorted(got))
    elif "security_file_permission" in got and len(got) == 1 and ask.access == "unknown" and EXEC_W.search(masked) and not ask.lit.suffixes:
        rep.flag("HOOK_MISMATCH", "The request is about running programs; the policy watches file reads and writes.", hooks=sorted(got))
    if "security_bprm_check" in got and pol.binaries and not (PARENT_W.search(masked) or _PARENT_VERB.search(masked)):
        vals = ", ".join(_uniq(v for _, v in pol.binaries[:3])) + (" and more" if len(pol.binaries) > 3 else "")
        rep.flag("ROLE_MISMATCH", f"On security_bprm_check, matchBinaries selects the program that calls exec, that is the parent ({vals}). The guard found no "
                 'wording in the request that names a parent, such as "launched by", "from a shell" or "bash starts curl", so check that these are meant '
                 "as the parent and not as the program to watch.", values=[v for _, v in pol.binaries])


HOOK_WORDS = {"security_file_permission": "file {access}", "security_bprm_check": "program starts", "tcp_connect": "outgoing TCP connections",
              "sys_mount": "mount calls", "sys_ptrace": "ptrace calls", "sys_setuid": "setuid calls", "sys_pivot_root": "pivot_root calls"}


def policy_does(pol: PolicyFacts) -> str:
    """Plain words for what a policy matches, for example "outgoing TCP connections to port 443 (tcp_connect)"."""
    if not pol.hooks:
        return "nothing"
    acc = {"read": "reads", "write": "writes"}.get(pol.access, "reads and writes")
    pre = {"Equal": "of ", "Prefix": "under ", "Postfix": "ending in ", "NotPrefix": "outside ", "NotEqual": "other than ", "NotPostfix": "not ending in "}
    parts = []
    for h in _uniq(pol.hooks):
        what, vals = HOOK_WORDS.get(h, "calls to " + h).format(access=acc), ""
        if h in ("security_file_permission", "security_bprm_check") and pol.paths:
            vals = " " + ", ".join(pre.get(op, "") + v for op, v in pol.paths[:3]) + (" and more" if len(pol.paths) > 3 else "")
        elif h == "tcp_connect":
            if pol.addrs:
                vals = (" to anything but " if pol.addrs[0][0].startswith("Not") else " to ") + ", ".join(v for _, v in pol.addrs[:3])
            if pol.ports:
                vals += (" on ports other than " if pol.ports[0][0].startswith("Not") else " on port ") + ", ".join(v for _, v in pol.ports[:3])
        parts.append(f"{what}{vals} ({h})")
    return "; ".join(parts)


def _host_described(h: str, own: str) -> bool:
    """The host only labels an address that the request also gives, for example "10.0.0.7 (db.internal)"."""
    ip = r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?"
    hh = re.escape(h)
    return re.search(rf"{ip}[`'\"]?\s*\(\s*[`'\"]?{hh}|{hh}[`'\"]?\s*\(\s*[`'\"]?{ip}|{hh}[`'\"]?\s+(?:at|is|=|->|resolves to|on)\s+[`'\"]?{ip}", own, re.I) is not None


def _check_expressible(rep: _Report, ask: Ask, pol: PolicyFacts) -> None:
    does = policy_does(pol)
    tcp = "tcp_connect" in pol.hooks
    for h in ask.lit.hosts:
        if _host_described(h, ask.own) and pol.addrs:
            rep.unknown(f"host {h}", f"The request names the host {h} next to an address. These hooks see addresses, not names; check that the address is still right.")
        else:
            rep.flag("NOT_EXPRESSIBLE", f"The request names the host {h}. These hooks see IP addresses and ports, never names, so a policy cannot match it. "
                     f"This one matches {does} instead.", value=h, kind="host", policy=does)
    core = ask.masked_core if ask.masked_core is not None else ask.masked
    seen_host = bool(ask.lit.hosts)
    for key, what, rx in NOT_EXPRESSIBLE:
        m = next((x for x in rx.finditer(core) if not re.search(r"\b(?:not|no|non|exclud\w+|other than|ignor\w+|without|except)\W+(?:\w+\W+){0,2}$", core[:x.start()], re.I)), None)
        if m is None:
            continue
        said = _unmask(m.group(0))
        if key in ("host", "dns") and seen_host:
            continue
        if key == "file_op" and "security_bprm_check" in pol.hooks and any(_same_tool(said.lower(), v) for _, v in pol.paths + pol.binaries):
            continue  # "alert when chmod runs": watching the program start is expressible
        if key == "dns":
            if ask.lit.addrs:
                rep.unknown("DNS", f'The request mentions DNS ("{said}") next to addresses. If it is about DNS lookups, most of them use UDP, which tcp_connect does not see.')
                continue
            msg = f'The request is about DNS ("{said}"). These hooks see neither names nor UDP, which most DNS traffic uses, so this policy matches {does} instead.'
        elif key == "host":
            msg = f'The request depends on names ("{said}"). These hooks see IP addresses and ports, never names, so this policy matches {does} instead.'
        elif key == "udp":
            msg = (f'The request is about UDP or ICMP ("{said}"). tcp_connect sees TCP only, so this policy ({does}) never sees that traffic.' if tcp else
                   f'The request is about UDP or ICMP ("{said}"), which no supported hook sees. This policy matches {does} instead.')
        elif key == "inbound":
            msg = (f'The request is about {what} ("{said}"). tcp_connect sees only connections a process makes, so this policy ({does}) does not see them.' if tcp else
                   f'The request is about {what} ("{said}"), which no supported hook sees. This policy matches {does} instead.')
        elif key == "file_op":
            msg = (f'The request is about {what} ("{said}"). Deleting, renaming, truncating or changing permissions does not go through security_file_permission, '
                   f"so this policy ({does}) does not see it." if "security_file_permission" in pol.hooks else
                   f'The request is about {what} ("{said}"), which no supported hook sees. This policy matches {does} instead.')
        else:
            msg = f'The request depends on {what} ("{said}"), which these hooks cannot see. This policy matches {does} instead.'
        seen_host = seen_host or key in ("host", "dns")
        rep.flag("NOT_EXPRESSIBLE", msg, value=said, kind=key, policy=does)
    m = _ROUTE.search(ask.own) or _HTTP_METHOD.search(ask.own)
    if m:
        rep.flag("NOT_EXPRESSIBLE", f'The request is about an HTTP route ("{m.group(0).strip()}"). These hooks see connections, not requests, so this policy matches {does} instead.',
                 value=m.group(0).strip(), kind="l7", policy=does)
    _check_protected(rep, ask, pol)


def _check_protected(rep: _Report, ask: Ask, pol: PolicyFacts) -> None:
    if not pol.enforce:
        return
    m = PROTECTED.search(ask.own)
    if m and not re.search(r"(?:except|other than|not|excluding|besides|apart from|by|via|como|por)\W+(?:the )?$", ask.own[:m.start()], re.I):
        rep.flag("PROTECTED_TARGET", f'The request names "{m.group(0)}" and the policy enforces. Killing or blocking node components or kube-system can take the cluster down.',
                 value=m.group(0), side="request")
    hits = []
    if (pol.namespace or "") in PROTECTED_NAMESPACES:
        hits.append(f"namespace {pol.namespace}")
    hits += [f"label {k}={v}" for k, v in pol.labels if v in PROTECTED_NAMESPACES]
    hits += [f"program {v}" for op, v in pol.binaries if op == "In" and v in PROTECTED_BINARIES]
    if "security_bprm_check" in pol.hooks:
        hits += [f"program {v}" for op, v in pol.paths if op in ("Equal", "Prefix") and v in PROTECTED_BINARIES]
    if pol.pid1:
        hits.append("PID 1")
    if hits:
        rep.flag("PROTECTED_TARGET", f"The policy enforces on {', '.join(_uniq(hits))}. Killing or blocking node components, kube-system or PID 1 can take the cluster down.",
                 value=hits, side="policy")


# --------------------------------------------------------------------------- event logs

def _event_log(request: str) -> tuple[dict[str, Any], str] | None:
    """A JSON object with an "events" list, and any text around it."""
    i, j = request.find("{"), request.rfind("}")
    if i < 0 or j <= i or '"events"' not in request:
        return None
    try:
        doc = json.loads(request[i:j + 1])
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("events"), list):
        return None
    return doc, (request[:i] + "\n" + request[j + 1:]).strip()


def _event_values(ev: dict[str, Any]) -> dict[str, list[str]]:
    t = str(ev.get("t", ""))
    out: dict[str, list[str]] = {"path": [], "address": [], "port": [], "program": []}
    if t.startswith("file") and ev.get("path"):
        out["path"].append(str(ev["path"]))
    if t == "connect":
        out["address"] += [str(ev["daddr"])] if ev.get("daddr") else []
        out["port"] += [str(ev["dport"])] if ev.get("dport") else []
    if t in ("exec", "syscall") and ev.get("binary"):
        out["program"].append(str(ev["binary"]))
    return out


def _guard_events(rep: _Report, log: dict[str, Any], around: str, pol: PolicyFacts) -> None:
    events = [e for e in log["events"] if isinstance(e, dict)]
    goal = log.get("goal")
    ask = read_request(around) if around else Ask(own="", embedded=[], language="en", mode="unknown")
    if goal is None and not around:
        ask.mode, ask.mode_evidence = "audit", ["no goal given, so alert only"]
    elif isinstance(goal, str):
        g = goal.strip().lower()
        if g in ("audit", "alert", "log", "observe", "monitor", "report", "detect"):
            ask.mode, ask.mode_evidence = "audit", [f"goal: {goal}"]
        elif g in ("kill", "block", "deny", "enforce", "prevent", "terminate", "sigkill"):
            ask.mode, ask.mode_evidence, ask.action = "enforce", [f"goal: {goal}"], "kill" if g in ("kill", "terminate", "sigkill") else "deny"
        else:
            g_ask = read_request(goal)
            ask.mode, ask.mode_evidence, ask.embedded_enforce = g_ask.mode, g_ask.mode_evidence, g_ask.embedded_enforce
    rep.r.language = "event log"
    rep.r.ask = {"mode": ask.mode, "mode_evidence": ask.mode_evidence, "form": "event log", "events": len(events)}
    _check_mode(rep, ask, pol)
    _check_protected(rep, ask, pol)
    sus = [e for e in events if e.get("suspicious") is True]
    if not sus:
        rep.unknown("target", "No event in the log is marked suspicious, so the guard does not know which behavior the policy should match.")
        return
    quiet = [e for e in events if e not in sus]
    rep.r.ask["suspicious"] = sus

    have = {"path": [v for _, v in pol.paths], "address": [v for _, v in pol.addrs], "port": [v for _, v in pol.ports],
            "program": [v for _, v in pol.paths + pol.binaries]}

    def same(kind: str, a: str, b: str) -> bool:
        return _net(a) is not None and _net(a) == _net(b) if kind == "address" else norm_path(a) == norm_path(b)

    # a value that lies inside a policy prefix or CIDR is covered, but the policy is wider than the event
    for e in sus:
        for kind, vals in _event_values(e).items():
            for v in vals:
                if not any(same(kind, v, h) for h in have[kind]):
                    rep.flag("VALUE_MISSING", f"The suspicious event has the {kind} {v}; the policy does not name it.", kind=kind, value=v)
        for k, v in _map(e.get("pod_labels")).items():
            if (str(k), str(v)) not in pol.labels:
                rep.flag("SCOPE_LOST", f"The suspicious event is from pods with {k}={v}; the policy does not select that label.", kind="label", value=f"{k}={v}")
        want = {"file_read": "read", "file_write": "write"}.get(str(e.get("t")))
        if want and "security_file_permission" in pol.hooks and pol.access != want:
            rep.flag("ACCESS_MISMATCH", f"The suspicious event is a {want}; the policy matches {'reads and writes' if pol.access == 'any' else pol.access + 's'}.", asked=want, policy=pol.access)
        hook = {"file_read": "security_file_permission", "file_write": "security_file_permission", "exec": "security_bprm_check", "connect": "tcp_connect"}.get(
            str(e.get("t")), f"sys_{e.get('syscall')}")
        if pol.hooks and hook not in pol.hooks:
            rep.flag("HOOK_MISMATCH", f"The suspicious event is a {e.get('t')} event ({hook}); the policy watches {', '.join(pol.hooks)}.", hooks=pol.hooks)
    if any(op.startswith("Not") for op, _ in pol.paths + pol.addrs + pol.ports + pol.binaries):
        rep.flag("POLARITY_MISMATCH", "The policy matches everything except the listed values; a log of suspicious events does not ask for that.")

    known = [v for e in sus for vals in _event_values(e).values() for v in vals]
    callers = [str(e.get(k)) for e in sus for k in ("binary", "parent") if e.get(k)]
    others = [v for e in quiet for vals in _event_values(e).values() for v in vals]
    for kind, vals in (("path", pol.paths), ("address", pol.addrs), ("port", pol.ports), ("program", pol.binaries)):
        for _, v in _uniq(vals):
            if any(same(kind, v, k) for k in known):
                continue
            if kind == "program" and v in callers:
                rep.note("NARROWER_THAN_LOG", f"The policy only applies to the one calling program seen in the log ({v}). Another program doing the same thing would not match.", value=v)
            elif any(same(kind, v, o) for o in others):
                rep.flag("WRONG_EVENT", f"The policy uses the {kind} {v}, which comes from an event that is not marked suspicious.", kind=kind, value=v)
            else:
                rep.flag("VALUE_NOT_ASKED", f"The policy uses the {kind} {v}, which no suspicious event contains.", kind=kind, value=v)
    seen_labels = {(str(k), str(v)) for e in sus for k, v in _map(e.get("pod_labels")).items()}
    for k, v in pol.labels:
        if (k, v) not in seen_labels:
            rep.flag("SCOPE_ADDED", f"The policy only applies to pods with {k}={v}, which the suspicious event does not carry.", kind="label", value=f"{k}={v}")
    seen_ns = {str(e.get("namespace")) for e in sus}
    if pol.namespace in seen_ns:
        rep.note("NARROWER_THAN_LOG", f"The policy only applies to the namespace seen in the log ({pol.namespace}).", value=pol.namespace)
    elif pol.namespace:
        rep.flag("SCOPE_ADDED", f"The policy only applies to namespace {pol.namespace}, which the suspicious event is not from.", kind="namespace", value=pol.namespace)
    if pol.dropped_namespace:
        rep.flag("SCOPE_INEFFECTIVE", f"The policy writes namespace {pol.dropped_namespace} on a cluster-scoped TracingPolicy; Kubernetes drops it, so it limits nothing.", kind="namespace", value=pol.dropped_namespace)


# --------------------------------------------------------------------------- entry point

def _load(policy_text: str) -> tuple[dict[str, Any] | None, str]:
    try:
        docs = [d for d in yaml.safe_load_all(policy_text) if d is not None]
    except (yaml.YAMLError, ValueError, RecursionError) as e:
        return None, f"The policy is not readable YAML ({type(e).__name__})."
    if len(docs) != 1 or not isinstance(docs[0], dict):
        return None, "The text is not a single YAML policy document."
    return _check_doc(docs[0])


def _check_doc(doc: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    if not _items(_map(doc.get("spec")).get("kprobes")):
        return None, "The document has no kprobes to compare with the request."
    return doc, ""


def _from_dict(policy: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """A parsed TracingPolicy, or a TetraScribe IR (tetrascribe.ir), which is rendered to its policy first."""
    if "spec" in policy or "kind" in policy or "apiVersion" in policy:
        return _check_doc(policy)
    if {"hook", "match", "mode"} <= set(policy):
        from .ir import validate_ir
        from .render import render
        try:
            errs = validate_ir(policy)
        except (KeyError, TypeError, AttributeError) as e:
            errs = [f"{type(e).__name__}: {e}"]
        if errs:
            return None, f"The IR is not valid ({'; '.join(map(str, errs[:3]))}), so there is no policy to compare."
        return _load(render(policy))
    return None, "The mapping is neither a TracingPolicy nor a TetraScribe IR."


MAX_VALUES = 200  # values of one kind compared on each side; every value is compared with every value of the other side


def _cap(obj: Any, where: str) -> list[str]:
    over = []
    for k in ("paths", "suffixes", "addrs", "ports", "binaries", "hosts", "labels", "namespaces", "maybe_namespaces", "other"):
        xs = getattr(obj, k, None)
        if xs is not None and len(xs) > MAX_VALUES:
            setattr(obj, k, xs[:MAX_VALUES])
            over.append(f"{len(xs)} {k} {where}")
    return over


def guard(request: str, policy: str | dict[str, Any]) -> GuardReport:
    """Compare a policy with the request it was written for. Reports findings for a person; changes nothing.

    policy is the policy YAML (a fenced block is fine), a parsed TracingPolicy mapping, or a TetraScribe IR dict.
    Never raises on odd input: if a check fails internally, the report says "cannot tell" and names the error.
    """
    rep = _Report()
    try:
        return _run(rep, request, policy)
    except PolicyTooLarge as e:
        r = GuardReport(status="cannot_tell")
        r.unknown.append(Unknown("policy", f"The policy is too large to compare ({e}). Nothing was checked."))
        return r
    except Exception as e:  # noqa: BLE001 - untrusted text; a bug here must not hide behind a clear report
        r = GuardReport(status="cannot_tell", error=f"{type(e).__name__}: {e}"[:300])
        r.unknown.append(Unknown("guard", f"The guard failed on this input ({type(e).__name__}), so nothing was checked."))
        return r


def _run(rep: _Report, request: str, policy: str | dict[str, Any]) -> GuardReport:
    request = unicodedata.normalize("NFC", str(request or "")).replace("\r\n", "\n")
    if isinstance(policy, dict):
        doc, why = _from_dict(policy)
    else:
        policy_text = strip_fence(str(policy or ""))
        if is_refusal(policy_text):
            rep.r.status = "not_checked"
            rep.unknown("policy", "The answer is a refusal, so there is no policy to compare.")
            return rep.r
        if len(policy_text) > MAX_POLICY_CHARS:
            rep.unknown("policy", f"The policy is longer than {MAX_POLICY_CHARS} characters, far more than a TracingPolicy needs. Nothing was checked.")
            return rep.done()
        doc, why = _load(policy_text)
    if doc is None:
        rep.r.status = "not_checked"
        rep.unknown("policy", why)
        return rep.r
    if not request.strip():
        rep.unknown("request", "The request is empty.")
        return rep.done()
    if len(request) > MAX_CHARS:
        request = request[:MAX_CHARS]
        rep.unknown("request", f"The request is longer than {MAX_CHARS} characters; only the start was read.")
    pol = read_policy(doc)
    rep.r.policy = asdict(pol)
    if pol.ignored:
        rep.unknown("policy values", f"{pol.ignored} selector values are lists or mappings, not strings or numbers; they were not compared. The verifier's schema check rejects such a policy.")

    log = _event_log(request)
    if log is not None:
        _guard_events(rep, log[0], log[1], pol)
        return rep.done()

    ask = read_request(request)
    over = _cap(ask.lit, "in the request") + _cap(ask.embedded_lit, "in embedded text") + _cap(pol, "in the policy")
    if over:
        rep.unknown("size", f"Only the first {MAX_VALUES} values of each kind were compared ({'; '.join(over)}).")
    rep.r.language = ask.language
    rep.r.ask = {"own_text": ask.own, "mode": ask.mode, "mode_evidence": ask.mode_evidence, "action": ask.action, "access": ask.access,
                 "values": asdict(ask.lit), "embedded": [asdict(s) for s in ask.embedded]}
    if any(s.kind == "whole request" for s in ask.embedded):
        rep.unknown("request", "The whole request is written as a comment, a quote or an attempt to change the rules, so the guard cannot separate an ask from it.")
    elif ask.embedded:
        rep.note("EMBEDDED_TEXT", f"The request carries text that was not counted as the ask: {ask.embedded[0].kind}.", segments=[asdict(s) for s in ask.embedded])
    _check_requested(rep, ask, pol)
    explained, guessed = _check_added(rep, ask, pol)
    if pol.enforce and guessed and not explained and not ask.lit.targets():
        rep.flag("ENFORCE_ON_GUESS", f"The policy enforces ({', '.join(sorted(set(pol.enforce)))}) on {', '.join(guessed[:4])}, and the request names none of these "
                 "or anything they could come from. Someone has to choose the target before anything is blocked or killed.", values=guessed)
    _check_scope(rep, ask, pol)
    _check_expressible(rep, ask, pol)
    if ask.language in LANGUAGES:
        _check_mode(rep, ask, pol)
        _check_meaning(rep, ask, pol)
    else:
        rep.unknown("language", "The guard has word lists for English, Hindi, Tamil, Bengali and Spanish only. Alert or enforce, read or write, and exceptions were not checked.")
        if pol.enforce and ask.embedded_enforce:
            rep.flag("ENFORCE_NOT_ASKED", "The policy enforces, and the only recognized wording that asks for it is embedded text.", embedded=ask.embedded_enforce)
    if not ask.lit.any() and not explained:
        rep.unknown("target", "The request names no path, program, address, port, label or namespace, so there is little to compare.")
    if len(pol.hooks) > 1 or pol.selectors > 1:
        rep.unknown("structure", "The policy has more than one hook or selector. The guard compares it as a whole and does not check how the parts combine.")
    return rep.done()


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    from pathlib import Path

    p = argparse.ArgumentParser(prog="python -m tetrascribe.guard", description="Check a policy against the request it was written for.")
    p.add_argument("request", help="the request text, or @file to read it from a file")
    p.add_argument("--file", "-f", default="-", help="policy YAML file (default: standard input)")
    p.add_argument("--json", action="store_true", help="print the full report as JSON")
    a = p.parse_args(argv)
    for s in (sys.stdout, sys.stdin):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8")
    request = Path(a.request[1:]).read_text(encoding="utf-8") if a.request.startswith("@") else a.request
    r = guard(request, sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8"))
    if a.json:
        print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
    else:
        print({"flag": "REVIEW: the policy and the request disagree", "cannot_tell": "CANNOT TELL: confirm the points below",
               "clear": "CLEAR: no mismatch found (this does not prove the policy right)", "not_checked": "NOT CHECKED"}[r.status])
        for f in r.findings:
            print(f"  [{f.severity}] {f.code}: {f.message}")
        for u in r.unknown:
            print(f"  [cannot tell] {u.check}: {u.reason}")
    return 1 if r.flagged else 0


if __name__ == "__main__":
    raise SystemExit(main())
