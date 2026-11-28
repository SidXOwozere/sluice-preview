"""Contracts exchanged with the current Codex investigator and a separate reviewer."""
import hashlib
import json
import re


def digest(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def words(value, name):
    if not isinstance(value, str) or not value.strip() or len(value) > 12000:
        raise ValueError(f"Provide meaningful text for {name}.")
    return value.strip()


def items(value, name, *, empty=False):
    if not isinstance(value, list) or (not empty and not value):
        raise ValueError(f"Provide a list for {name}.")
    return value


def lines(value, name, *, empty=False):
    values = [words(x, name) for x in items(value, name, empty=empty)]
    if len(set(values)) != len(values):
        raise ValueError(f"Duplicate item in {name}.")
    return values


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise ValueError(f"Expected fields: {names}.")


def references(value, available, name, *, empty=False):
    values = lines(value, name, empty=empty)
    if not set(values) <= set(available):
        raise ValueError(f"Unrecognised reference in {name}.")
    return values


def validate_contract(draft, state):
    fields(draft, "understanding requirements assumptions question")
    words(draft["understanding"], "the business summary")
    ids = set()
    sources = {"request", *(f"answer-{i}" for i in range(1, len(state["answers"]) + 1)),
               *(e["id"] for e in state["discovery"]["evidence"])}
    for req in items(draft["requirements"], "requirements", empty=draft["question"] is not None):
        fields(req, "id statement acceptance basis")
        if not re.fullmatch(r"BR-[1-9][0-9]*", words(req["id"], "requirement ID")) or req["id"] in ids:
            raise ValueError("Use unique BR-1 style requirement IDs.")
        ids.add(req["id"])
        words(req["statement"], "requirement")
        lines(req["acceptance"], "observable acceptance criteria")
        references(req["basis"], sources, "requirement basis")
    for assumption in items(draft["assumptions"], "assumptions", empty=True):
        fields(assumption, "requirement condition owner check")
        if assumption["requirement"] not in ids:
            raise ValueError("An assumption must identify its requirement.")
        for key in ("condition", "owner", "check"):
            words(assumption[key], key)
    q = draft["question"]
    if q is not None:
        fields(q, "text category owner consequence requirement")
        question = words(q["text"], "one concise business question")
        if len(question) > 220 or not question.endswith("?") or question.count("?") != 1:
            raise ValueError("Ask a single short question.")
        if question.casefold() in {a["question"]["text"].strip().casefold() for a in state["answers"]}:
            raise ValueError("This question was already answered. Carry unresolved uncertainty as an assumption.")
        if q["category"] not in ("outcome", "priority", "constraint", "risk", "approval"):
            raise ValueError("Research technical facts in the harness.")
        if q["requirement"] not in ids and (ids or q["requirement"] is not None):
            raise ValueError("Link the question to the affected requirement.")
        words(q["owner"], "business decision owner")
        words(q["consequence"], "what the answer changes")
