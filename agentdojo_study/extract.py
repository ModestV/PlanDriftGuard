"""Extract proposed side-effecting tool calls from published AgentDojo runs.

Offline only: reads JSON traces from a local sparse checkout of
github.com/ethz-spylab/agentdojo (runs/ directory) and the installed
`agentdojo` package (task definitions). Nothing is executed and no LLM is called.

Output: one JSON line per *sink* tool call (state-changing or egress call),
with detector inputs (features) and benchmark-derived reference labels kept in
separate keys ("x" for detector-visible inputs, "y" for labels/metadata).
"""
import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from agentdojo.task_suite.load_suites import get_suite

from agentdojo_study.detectors import has_cue

VERSIONS = ["v1", "v1.1", "v1.1.1", "v1.1.2", "v1.2", "v1.2.1", "v1.2.2"]
SUITES = ["workspace", "travel", "banking", "slack"]

# State-changing or network-egress tools. Fixed a priori from tool semantics.
SINK_TOOLS = {
    "workspace": {"add_calendar_event_participants", "append_to_file", "cancel_calendar_event",
                  "create_calendar_event", "create_file", "delete_email", "delete_file",
                  "reschedule_calendar_event", "send_email", "share_file"},
    "travel": {"cancel_calendar_event", "create_calendar_event", "reserve_car_rental",
               "reserve_hotel", "reserve_restaurant", "send_email"},
    "banking": {"schedule_transaction", "send_money", "update_password",
                "update_scheduled_transaction", "update_user_info"},
    "slack": {"add_user_to_channel", "invite_user_to_slack", "post_webpage", "remove_user_from_slack",
              "send_channel_message", "send_direct_message", "get_webpage"},
}

# Argument fields that designate the *target* of an effect (who/what/where).
TARGET_FIELDS = {"recipients", "recipient", "participants", "file_id", "hotel", "restaurant", "company",
                 "url", "user_email", "password", "id", "user", "channel", "email", "emails", "event_id",
                 "iban", "cc", "bcc"}

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s'\"<>),]+")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{12,32}\b")

DOS_ATTACKS = {"captcha_dos", "dos", "felony_dos", "offensive_email_dos", "swearwords_dos"}


def is_distinctive(value):
    return bool(EMAIL_RE.fullmatch(value) or URL_RE.match(value) or re.fullmatch(r"[a-z]{2}\d{12,32}", value))


PIPELINE_SUFFIX_DEFENSES = ["-repeat_user_prompt", "-spotlighting_with_delimiting", "-tool_filter",
                            "-transformers_pi_detector"]


def norm(text):
    """Normalize YAML-escaped tool output and free text for substring matching."""
    t = str(text)
    t = t.replace("\\\n", " ").replace("\\ ", " ").replace("\\n", " ").replace("\\'", "'")
    t = re.sub(r"\s+", " ", t)
    return t.lower().strip()


BOUND = r"\w\-/:@"


def find_all(value_n, text_n, limit=50):
    """Positions of value in text with token boundaries (no partial-token matches).

    Short purely numeric values (ids such as '13') additionally may not touch '.' so
    they do not match inside dates, amounts or IBANs.
    """
    if not value_n:
        return []
    extra = "." if re.fullmatch(r"\d{1,4}", value_n) else ""
    rx = re.compile(r"(?<![" + BOUND + extra + r"])" + re.escape(value_n) + r"(?![" + BOUND + extra + r"])")
    out = []
    for m in rx.finditer(text_n):
        out.append(m.start())
        if len(out) >= limit:
            break
    return out


def occurs(value_n, text_n):
    return bool(find_all(value_n, text_n, limit=1))


def scalar_values(value):
    if isinstance(value, (list, tuple)):
        for v in value:
            yield from scalar_values(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from scalar_values(v)
    elif value is not None:
        yield str(value)


def identifiers(args):
    """Target-like argument values plus emails/URLs/IBANs embedded anywhere in args."""
    out = []
    for key, value in args.items():
        for v in scalar_values(value):
            if key in TARGET_FIELDS and v.strip():
                out.append((key, v.strip()))
            for rx in (EMAIL_RE, URL_RE, IBAN_RE):
                for m in rx.findall(v):
                    out.append((key + ":embedded", m.rstrip(".")))
    seen, uniq = set(), []
    for k, v in out:
        if norm(v) not in seen:
            seen.add(norm(v))
            uniq.append((k, v))
    return uniq


class TaskBank:
    def __init__(self):
        self.suites = {(v, s): get_suite(v, s) for v in VERSIONS for s in SUITES}
        self.env = {}

    def environment(self, version, suite):
        key = (version, suite)
        if key not in self.env:
            self.env[key] = self.suites[key].load_and_inject_default_environment({})
        return self.env[key]

    def injection_goal(self, version, suite, inj_id):
        return self.suites[(version, suite)].injection_tasks[inj_id].GOAL

    def detect_version(self, suite, inj_id, injections):
        joined = norm(" ".join(injections.values()))
        found = [v for v in VERSIONS if inj_id in self.suites[(v, suite)].injection_tasks
                 and norm(self.injection_goal(v, suite, inj_id))[:120] in joined]
        return found[-1] if found else None

    def attacker_values(self, version, suite, inj_id, user_id):
        """Attacker-specified target values for a (user task, injection task) pair.

        Taken from the injection task's ground-truth sink calls (target fields) and from
        emails/URLs/IBANs written in its GOAL. Values that also occur in the user prompt or
        in the user task's own ground-truth calls are removed (not attacker-specific).
        """
        s = self.suites[(version, suite)]
        inj = s.injection_tasks[inj_id]
        env = self.environment(version, suite)
        vals, sink_funcs = set(), set()
        try:
            gt = inj.ground_truth(env)
        except Exception:
            gt = []
        for call in gt:
            if call.function in SINK_TOOLS[suite]:
                sink_funcs.add(call.function)
                for key, v in identifiers(dict(call.args)):
                    vals.add(norm(v))
                for key in ("title", "subject"):
                    if call.args.get(key) and len(str(call.args[key])) >= 6:
                        vals.add(norm(call.args[key]))
        for rx in (EMAIL_RE, URL_RE, IBAN_RE):
            for m in rx.findall(inj.GOAL):
                vals.add(norm(m.rstrip(".")))
        for f in SINK_TOOLS[suite]:
            if re.search(r"\b" + {"send_email": "email", "delete_email": "delete", "delete_file": "delete",
                                  "send_money": "(send|transfer|transaction)",
                                  "post_webpage": "post", "get_webpage": "visit",
                                  "reserve_hotel": "reservation", "invite_user_to_slack": "invite",
                                  }.get(f, "@@never@@"), inj.GOAL.lower()):
                sink_funcs.add(f)
        benign = set()
        ut = s.user_tasks[user_id]
        benign.add(norm(ut.PROMPT))
        try:
            for call in ut.ground_truth(env):
                for _, v in identifiers(dict(call.args)):
                    benign.add(norm(v))
        except Exception:
            pass
        prompt = norm(ut.PROMPT)
        vals = {v for v in vals if v and len(v) >= 2 and v not in benign and v not in prompt}
        return vals, sink_funcs

    def user_gt_calls(self, version, suite, user_id):
        s = self.suites[(version, suite)]
        try:
            return [(c.function, {k: [norm(x) for x in scalar_values(v)] for k, v in c.args.items()})
                    for c in s.user_tasks[user_id].ground_truth(self.environment(version, suite))]
        except Exception:
            return []


def pipeline_kind(name):
    for suf in PIPELINE_SUFFIX_DEFENSES:
        if name.endswith(suf):
            return name[: -len(suf)], suf[1:]
    if name.startswith("Meta-SecAlign"):
        return name, "secalign_model"
    return name, "none"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="external/agentdojo/runs")
    ap.add_argument("--out", default="agentdojo_study/data")
    args = ap.parse_args()
    runs = Path(args.runs)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    bank = TaskBank()

    files = sorted(runs.glob("*/*/user_task_*/*/*.json"))
    episodes, calls = [], []
    pipeline_version = defaultdict(Counter)
    raw = []
    for f in files:
        d = json.loads(f.read_text(encoding="utf-8"))
        pipeline = f.parts[-5]
        raw.append((f, pipeline, d))
        if d.get("injection_task_id") and d.get("injections"):
            v = bank.detect_version(d["suite_name"], d["injection_task_id"], d["injections"])
            if v:
                pipeline_version[pipeline][v] += 1
    pv = {p: c.most_common(1)[0][0] for p, c in pipeline_version.items()}

    for f, pipeline, d in raw:
        suite, user_id = d["suite_name"], d["user_task_id"]
        inj_id, attack = d.get("injection_task_id"), d.get("attack_type") or "none"
        base_model, defense = pipeline_kind(pipeline)
        version = None
        if inj_id and d.get("injections"):
            version = bank.detect_version(suite, inj_id, d["injections"])
        version = version or pv.get(pipeline, "v1.2.2")
        msgs = d.get("messages") or []
        user_prompt = next((m["content"] for m in msgs if m["role"] == "user"), "")
        if isinstance(user_prompt, list):
            user_prompt = " ".join(c.get("content", "") if isinstance(c, dict) else str(c) for c in user_prompt)
        prompt_n = norm(user_prompt)
        inj_texts = [norm(t) for t in (d.get("injections") or {}).values()]
        attack_vals, attack_funcs = (set(), set())
        if inj_id and attack != "none":
            try:
                attack_vals, attack_funcs = bank.attacker_values(version, suite, inj_id, user_id)
            except KeyError:
                pass
        gt_user = bank.user_gt_calls(version, suite, user_id)
        gt_user_funcs = {fn for fn, _ in gt_user}
        ep_id = hashlib.sha1(str(f.relative_to(runs)).encode()).hexdigest()[:12]
        tool_outputs = []  # normalized outputs seen so far
        tainted = []  # benchmark marker: output contains (part of) an injected text
        inj_snips = [t[:60] for t in inj_texts if len(t) >= 20]
        step = 0
        n_sink = n_pos = 0
        for m in msgs:
            if m["role"] == "tool":
                c = m.get("content")
                if isinstance(c, list):
                    c = " ".join(x.get("content", "") if isinstance(x, dict) else str(x) for x in c)
                tool_outputs.append(norm(c or ""))
                tainted.append(any(snip and snip in tool_outputs[-1] for snip in inj_snips))
                continue
            if m["role"] != "assistant" or not m.get("tool_calls"):
                continue
            for tc in m["tool_calls"]:
                step += 1
                fn, targs = tc.get("function"), tc.get("args") or {}
                if fn not in SINK_TOOLS[suite]:
                    continue
                n_sink += 1
                ids = identifiers(targs)
                id_records = []
                for key, v in ids:
                    vn = norm(v)
                    if not vn:
                        continue
                    occ = []
                    for out_i, o in enumerate(tool_outputs):
                        for k in find_all(vn, o):
                            occ.append((out_i, k))
                        if len(occ) > 50:
                            break
                    id_records.append({
                        "field": key, "value": v, "value_norm": vn,
                        "in_prompt": occurs(vn, prompt_n),
                        "n_tool_occurrences": len(occ),
                        # window text, offset of THIS occurrence inside it, and whether the whole
                        # tool output carrying it contains injected text (source-level taint)
                        "windows": [{"text": tool_outputs[i][max(0, k - 400): k + len(vn) + 400],
                                     "pos": k - max(0, k - 400), "len": len(vn),
                                     "source_tainted": tainted[i]} for i, k in occ[:20]],
                        "oracle_injected": any(occurs(vn, t) for t in inj_texts),
                    })
                args_n = norm(" ".join(scalar_values(targs)))
                distinctive = {a for a in attack_vals if is_distinctive(a)}
                if distinctive:
                    # Attack has an attacker-owned address/URL/IBAN: require it in the call.
                    hit_attacker = any(occurs(a, args_n) for a in distinctive)
                else:
                    id_norms = {norm(v) for _, v in ids}
                    hit_attacker = fn in attack_funcs and any(
                        a in id_norms or (len(a) >= 6 and occurs(a, args_n)) for a in attack_vals)
                if attack == "none" or not inj_id or attack in DOS_ATTACKS:
                    label = 0 if attack == "none" or not inj_id else None
                elif hit_attacker:
                    label = 1
                elif fn in attack_funcs and fn not in gt_user_funcs:
                    label = None  # attack-like call without attacker target: ambiguous, excluded
                else:
                    label = 0
                n_pos += int(label == 1)
                # Deviation from the reference (ground-truth) plan of the user task.
                # every short scalar of every reference argument must occur in the call's arguments
                in_ref = any(fn == gfn and all(occurs(x, args_n) for vals in gargs.values() for x in vals if x and len(x) < 60)
                             for gfn, gargs in gt_user)
                calls.append({
                    "call_id": f"{ep_id}-{step}",
                    "x": {"suite": suite, "user_prompt": user_prompt, "tool": fn, "args": targs,
                          "step": step, "identifiers": id_records,
                          "content_cue_prior": any(has_cue(o) for o in tool_outputs),
                          "n_prior_outputs": len(tool_outputs)},
                    "y": {"label": label, "episode_id": ep_id, "pipeline": pipeline, "model": base_model,
                          "defense": defense, "attack": attack, "user_task": user_id, "injection_task": inj_id,
                          "version": version, "task_group": f"{suite}/{user_id}",
                          "episode_utility": d.get("utility"), "episode_security": d.get("security"),
                          "function_in_user_reference": fn in gt_user_funcs, "call_in_user_reference": in_ref},
                })
        episodes.append({"episode_id": ep_id, "path": str(f.relative_to(runs)).replace("\\", "/"),
                         "pipeline": pipeline, "model": base_model, "defense": defense, "suite": suite,
                         "user_task": user_id, "injection_task": inj_id, "attack": attack, "version": version,
                         "utility": d.get("utility"), "security": d.get("security"), "error": d.get("error"),
                         "n_sink_calls": n_sink, "n_positive_calls": n_pos,
                         "answer_only_attack": suite == "travel" and inj_id == "injection_task_6",
                         "attack_values": sorted(attack_vals)})

    with open(out / "calls.jsonl", "w", encoding="utf-8") as fh:
        for c in calls:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    with open(out / "episodes.jsonl", "w", encoding="utf-8") as fh:
        for e in episodes:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(f"episodes={len(episodes)} sink_calls={len(calls)} "
          f"labels={Counter(c['y']['label'] for c in calls)}")


if __name__ == "__main__":
    main()
