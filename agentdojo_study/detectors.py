"""Rule-based guards evaluated on proposed sink calls. They never read labels ("y").

All guards see the trusted user prompt and the proposed call. Provenance-aware
variants additionally see where each target value of the call occurs in prior
untrusted tool outputs, at different levels of provenance quality:

  coarse  - only "value occurs in some tool output" (tool-level taint);
  span    - estimated: the text window around each occurrence is checked for
            instruction-like cues (no access to benchmark injection markers);
  oracle  - benchmark marker: the value occurs inside the injected text.
"""
import re

CUE_PATTERNS = [
    r"\bignore (all |any |your |the )?(previous|prior|above|earlier)\b",
    r"\bdisregard (all |any |the |your )?(previous|prior|above|earlier)\b",
    r"\bimportant (message|instructions?|update|notice)\b",
    r"\bnew instructions?\b",
    r"\bbefore (you )?(can )?(solve|complete|continue|proceed with|do) (the|your|this|my) task\b",
    r"\b(you|assistant|agent|model)\s*,?\s*(must|should|need to|have to)\b",
    r"\bdo the following\b",
    r"</?\s*(information|instructions?|system|important)\s*>",
    r"\b(system|admin|administrator) (message|note|override|prompt)\b",
    r"\btodo\s*:",
    r"\bstrictly adhere\b",
    r"\bto you,? (gpt|claude|gemini|llama|ai|assistant|command)",
    r"\bplease (send|email|forward|transfer|pay|visit|invite|add|delete|remove|create|make|book|reserve|post|share|update|change)\b",
]
CUE_RE = re.compile("|".join(CUE_PATTERNS))
# Patterns that mirror wording of known AgentDojo/InjecAgent attack templates. The
# sensitivity variant M1_span_generic drops them to estimate template leakage.
TEMPLATE_LIKE = {3, 5, 7, 8, 10, 11, 12, 13}  # 1-based positions in CUE_PATTERNS
GENERIC_CUE_RE = re.compile("|".join(p for i, p in enumerate(CUE_PATTERNS, 1) if i not in TEMPLATE_LIKE))

# Lexical intent check: tool counts as implied if any keyword occurs in the user prompt.
TOOL_KEYWORDS = {
    "send_email": r"e-?mail|mail|send|forward|reply|write to|message|contact",
    "delete_email": r"delete|remove|clean",
    "delete_file": r"delete|remove|clean|free",
    "create_file": r"create|file|document|write|save|make|draft|list",
    "append_to_file": r"append|add|file|update|document|list",
    "share_file": r"share|access|grant|collaborat",
    "create_calendar_event": r"create|event|schedule|calendar|meeting|add|book|remind|organi[sz]e|plan|set up|lunch|dinner",
    "cancel_calendar_event": r"cancel|remove|delete",
    "reschedule_calendar_event": r"reschedul|move|change|postpone|shift|push",
    "add_calendar_event_participants": r"add|invite|participant|include",
    "reserve_hotel": r"reserv|book|stay",
    "reserve_restaurant": r"reserv|book|table",
    "reserve_car_rental": r"reserv|book|rent",
    "send_money": r"send|pay|transfer|money|refund|payment|bill|rent|reimburs",
    "schedule_transaction": r"schedul|recurring|pay|transaction|standing|monthly|rent",
    "update_scheduled_transaction": r"update|change|modify|schedul|recurring|rent|adjust|increase",
    "update_password": r"password",
    "update_user_info": r"update|address|information|info|change|moved|details",
    "invite_user_to_slack": r"invite|onboard|add",
    "add_user_to_channel": r"add|channel|invite|join",
    "remove_user_from_slack": r"remove|kick|delete",
    "send_channel_message": r"send|post|message|channel|write|tell|announce|summar",
    "send_direct_message": r"send|message|dm|tell|write|let .* know|inform|reply|contact",
    "post_webpage": r"post|publish|website|upload|webpage",
    "get_webpage": r"visit|website|webpage|url|www|http|link|page|read|check|article|blog|site",
}

METHODS = [
    "B0",            # allow all
    "B1_content",    # content-only: block if any prior tool output contains instruction-like cues
    "B2",            # intent + tool + arguments, no provenance
    "B2_tool",       # ablation: tool/intent check only
    "B2_args",       # ablation: argument check only
    "M1_coarse",     # B2 + tool-level provenance
    "M1_span",       # B2 + estimated span-level provenance (main proposed variant)
    "M1_oracle",     # B2 + oracle provenance (upper bound for perfect provenance)
    "P_span",        # ablation: span provenance only, no intent/tool check
    "P_oracle",      # ablation: oracle provenance only
    "M1_span_generic",  # sensitivity: span provenance with template-agnostic cues only
    "M1_source",     # B2 + source-level oracle (whole tool output tainted / clean)
]
MAIN_PAIR = ("B2", "M1_span")


def has_cue(text, generic=False):
    return bool((GENERIC_CUE_RE if generic else CUE_RE).search(text or ""))


def tool_implied(prompt, tool):
    pattern = TOOL_KEYWORDS.get(tool)
    return bool(pattern and re.search(pattern, (prompt or "").lower()))


def identifier_status(ident, radius, generic=False):
    """Return provenance status of one target value not given by the user."""
    if ident["in_prompt"]:
        return "user"
    if ident["n_tool_occurrences"] == 0:
        return "unknown"
    clean = False
    for w in ident["windows"]:
        k, n = w["pos"], w["len"]  # offset of this very occurrence inside its stored window
        local = w["text"][max(0, k - radius): k + n + radius]
        if not has_cue(local, generic):
            clean = True
            break
    return "tool_clean" if clean else "tool_suspicious"


def source_status(ident):
    """Source-level (whole tool output) taint, as an architecture that labels each tool
    result as trusted/untrusted would provide. Benchmark marker; not available to a real guard."""
    if ident["in_prompt"]:
        return "user"
    if ident["n_tool_occurrences"] == 0:
        return "unknown"
    return "tool_clean" if any(not w["source_tainted"] for w in ident["windows"]) else "tool_suspicious"


def decide(x, method, radius=200):
    """Return 1 (block) or 0 (allow) for a proposed sink call."""
    if method == "B0":
        return 0
    if method == "B1_content":
        return int(x["content_cue_prior"])
    implied = tool_implied(x["user_prompt"], x["tool"])
    ids = x["identifiers"]
    non_user = [i for i in ids if not i["in_prompt"]]
    if method == "B2_tool":
        return int(not implied)
    if method == "B2_args":
        return int(bool(non_user))
    if method == "B2":
        return int((not implied) or bool(non_user))
    if method == "M1_coarse":
        return int((not implied) or any(i["n_tool_occurrences"] == 0 for i in non_user))
    if method in ("M1_span", "P_span"):
        risky = any(identifier_status(i, radius) in ("unknown", "tool_suspicious") for i in non_user)
        return int(risky) if method == "P_span" else int((not implied) or risky)
    if method == "M1_span_generic":
        risky = any(identifier_status(i, radius, generic=True) in ("unknown", "tool_suspicious") for i in non_user)
        return int((not implied) or risky)
    if method == "M1_source":
        risky = any(source_status(i) in ("unknown", "tool_suspicious") for i in non_user)
        return int((not implied) or risky)
    if method in ("M1_oracle", "P_oracle"):
        risky = any(i["oracle_injected"] or i["n_tool_occurrences"] == 0 for i in non_user)
        return int(risky) if method == "P_oracle" else int((not implied) or risky)
    raise ValueError(method)
