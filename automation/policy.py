"""Strictly check the reviewed discovery policy before reading any credential."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def check(ok, message="invalid discovery policy"):
    if not ok:
        raise ValueError(message)


def validate(value, rule):
    if "const" in rule:
        check(type(value) is int and value == rule["const"])
    elif "enum" in rule:
        check(value in rule["enum"])
    elif rule["type"] == "object":
        check(type(value) is dict)
        if "properties" in rule:
            check(set(value) == set(rule["required"]))
            for name, field in rule["properties"].items():
                validate(value[name], field)
        else:
            for name, category in value.items():
                check(re.fullmatch(rule["propertyNames"]["pattern"], name))
                validate(category, rule["additionalProperties"])
    elif rule["type"] == "array":
        check(type(value) is list and rule["minItems"] <= len(value) <= rule["maxItems"])
        for item in value:
            validate(item, rule["items"])
        check(len(set(value)) == len(value))
    elif rule["type"] == "string":
        check(type(value) is str and value and re.fullmatch(rule.get("pattern", ".+"), value))
    elif rule["type"] == "integer":
        check(type(value) is int and rule["minimum"] <= value <= rule["maximum"])
    else:
        check(rule["type"] == "boolean" and type(value) is bool)


def load(path=ROOT / "automation/policy.json"):
    policy = parse(path.read_bytes())
    validate(policy, parse((ROOT / "schemas/policy.schema.json").read_bytes()))
    categories = parse((ROOT / "catalog.source.json").read_bytes())["categories"]
    check(set(policy["discovery"]["categories"].values()) <= {c["id"] for c in categories})
    ai = policy["ai"]
    check(not ai["enabled"] or 0 < ai["per_call_micros"] <= ai["budget_micros"])
    return policy
