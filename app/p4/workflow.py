"""Append-only decision generations. The P3 journal serialises writers and publishes atomically."""
from copy import deepcopy
from datetime import datetime, timezone
import json
import re
from pathlib import Path

from p3.journal import append, run_dir, serial_run


from .contracts import digest, fields, validate_contract, words
from .discovery import discover


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def receipts(directory):
    # P3 receipt names begin with nanosecond wall time. The logical revision also
    # orders writes when the system clock moves backwards.
    rows = []
    for path in directory.glob("*.json"):
        if not re.fullmatch(r"[0-9]+-[0-9a-f]{12}\.json", path.name):
            continue
        if path.is_symlink():
            raise ValueError("Invalid linked receipt.")
        receipt = json.loads(path.read_text(encoding="utf-8"))
        if receipt["id"] + ".json" != path.name or digest(receipt["state"]) != receipt["digest"]:
            raise ValueError("A saved decision receipt changed.")
        rows.append(receipt)
    if not rows:
        raise ValueError("Start this run with build or improve.")
    rows.sort(key=lambda row: row["state"]["revision"])
    previous = None
    for n, row in enumerate(rows, 1):
        if row["state"]["revision"] != n or row["state"]["previous"] != previous:
            raise ValueError("A decision revision is missing or has conflicting history.")
        previous = row["digest"]
    return rows


def latest(directory):
    return receipts(directory)[-1]["state"]


def save(directory, state, action, previous=None):
    state["previous"] = previous
    state["revision"] += 1
    state["updated_at"] = now()
    append(directory, {"action": action, "state": state, "digest": digest(state)})
    return state


def start(home, run, mode, request, sources, target=None, *, engineering_requested=False, pin_inputs=False):
    words(request, "the business request")
    if mode not in ("build", "improve") or (mode == "improve") != bool(target):
        raise ValueError("Identify the target application when improving it.")
    source_paths = list(dict.fromkeys(([target] if target else []) + list(sources)))
    if not source_paths:
        raise ValueError("Select an explicit local evidence source.")
    # Preserve cwd-independent intake when the run is resumed.
    source_paths = [str(Path(s).absolute()) for s in source_paths]
    directory = run_dir(run, home)
    with serial_run(directory):
        if any(directory.glob("*.json")):
            raise ValueError("Run already exists. Resume it or choose a new name.")
        result = discover(source_paths, pin_inputs=True) if pin_inputs else discover(source_paths)
        target_evidence = [e["id"] for e in discover([source_paths[0]])["evidence"]] if target else []
        if target and not target_evidence:
            raise ValueError("Select a target source that identifies the application or its documented capabilities.")
        state = {"run": run, "mode": mode, "request": request.strip(), "target": source_paths[0] if target else None,
                 "target_evidence": target_evidence, "prior_contract": None,
                 "engineering_requested": engineering_requested,
                 "sources": source_paths, "discovery": result, "answers": [], "contract": None,
                 "contract_version": 0, "proposal": None, "previous_review": None, "review": None, "revision": 0}
        return save(directory, state, "start")


def current_evidence(state):
    prior = state["discovery"].get("source_pins")
    live = discover(state["sources"], pin_inputs=True) if prior is not None else discover(state["sources"])
    if prior is not None and prior != live["source_pins"]:
        changed = [name for name in prior if prior[name] != live["source_pins"].get(name)]
        raise ValueError("The evidence has changed. Explicitly select each changed source for reassessment: " + ", ".join(changed))
    if digest(live) != digest(state["discovery"]):
        raise ValueError("The evidence has changed. Refresh this run and reassess the affected decisions.")


def invalidate(state):
    if state["review"]:
        state["previous_review"] = {"proposal_digest": state["proposal"]["digest"], "review": state["review"]}
    state["proposal"] = state["review"] = None
    product = state.pop("product", None)
    if product:
        state["prior_product"] = product
    state.pop("checks", None)
    state.pop("task_review", None)


def accepted_scope(contract, requirement):
    """Only carry an owner's decision across edits to unrelated requirements."""
    declaration = {k: requirement[k] for k in ("id", "statement", "acceptance", "basis")}
    assumptions = [a for a in contract["assumptions"] if a["requirement"] == requirement["id"]]
    return digest([declaration, assumptions])


def record(directory, stage, submission):
    with serial_run(directory):
        state = latest(directory)
        previous = digest(state)
        fields(submission, "base content")
        if submission["base"] != previous:
            raise ValueError("The return belongs to another decision revision. Read a fresh packet.")
        content = submission["content"]
        current_evidence(state)
        if stage == "contract":
            validate_contract(content, state)
            prior = state["contract"] or state["prior_contract"]
            approved = {accepted_scope(prior, req): req["approval"] for req in prior["requirements"]
                        if req["status"] == "approved"} if prior else {}
            invalidate(state)
            state["contract"] = deepcopy(content)
            for req in state["contract"]["requirements"]:
                req["status"] = "provisional"
                approval = approved.get(accepted_scope(content, req))
                if approval and not (content["question"] and content["question"]["requirement"] == req["id"]):
                    req.update(status="approved", approval=approval)
            state["previous_review"] = None
            state["contract_version"] += 1
        else:
            raise ValueError("Unknown submission stage.")
        return save(directory, state, stage, previous)


def revise(directory, action, base, **values):
    with serial_run(directory):
        state = latest(directory)
        previous = digest(state)
        if previous != base:
            raise ValueError("The decision version has changed. Read the current summary.")
        if action == "answer":
            if not state["contract"] or not state["contract"]["question"]:
                raise ValueError("There is no outstanding business question.")
            state["answers"].append({"question": state["contract"]["question"],
                                    "answer": words(values["answer"], "the answer"),
                                    "contract_version": state["contract_version"]})
            state["prior_contract"] = state["contract"]
            state["contract"] = None
        else:
            raise ValueError("Unknown revision action.")
        invalidate(state)
        # Previous challenges remain in the journal. A different contract/evidence
        # generation gets its own independent review and bounded correction pass.
        state["previous_review"] = None
        return save(directory, state, action, previous)
