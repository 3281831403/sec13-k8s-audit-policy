"""Audit policy review: rule matching, stage filtering and event emission."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid audit policy"
STAGES = ("parse", "request", "match", "stages", "emit")
LEVELS = ("None", "Metadata", "Request", "RequestResponse")
PHASES = ("RequestReceived", "ResponseStarted", "ResponseComplete", "Panic")
VERBS = (
    "get",
    "list",
    "watch",
    "create",
    "update",
    "patch",
    "delete",
    "deletecollection",
    "connect",
    "proxy",
)
REDACT = ("data", "password", "secret", "token", "credentials", "private_key")
_REDACT_SET = frozenset(REDACT)
MAX_RULES = 12
MAX_ITEMS = 4
MAX_NAMES = 3
MAX_DEPTH = 4
MAX_TEXT = 200
WILDCARD = "*"


def _label(value, limit=40):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def _text_value(value, limit=MAX_TEXT):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if len(value) > limit:
        raise ValueError(ERROR)
    return value


def profile():
    """Report the audit vocabulary and the policy budgets."""
    return {
        "stages": list(STAGES),
        "levels": list(LEVELS),
        "phases": list(PHASES),
        "verbs": list(VERBS),
        "redact": list(REDACT),
        "max_rules": MAX_RULES,
        "max_depth": MAX_DEPTH,
    }


def _parse_resource(raw):
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) not in ({"group", "resource"}, {"group", "resource", "resourceNames"}):
        raise ValueError(ERROR)
    group = _label(raw["group"], 40) if raw["group"] else ""
    resource = _label(raw["resource"], 40) if raw["resource"] != WILDCARD else WILDCARD
    if resource != WILDCARD and (not resource.islower() or "_" in resource):
        raise ValueError(ERROR)
    row = {"group": group, "resource": resource}
    if "resourceNames" in raw:
        names = _items(raw["resourceNames"], 1, MAX_NAMES)
        clean = []
        for item in names:
            text = _label(item, 64)
            if text in clean:
                raise ValueError(ERROR)
            clean.append(text)
        row["resourceNames"] = clean
    return row


def _parse_rule(raw):
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    allowed = {
        "level",
        "verbs",
        "resources",
        "namespaces",
        "users",
        "groups",
        "nonResourceURLs",
        "omitStages",
    }
    if not set(raw) <= allowed or "level" not in raw:
        raise ValueError(ERROR)
    if raw["level"] not in LEVELS:
        raise ValueError(ERROR)
    rule = {"level": raw["level"]}
    if "verbs" in raw:
        verbs = []
        for item in _items(raw["verbs"], 1, MAX_ITEMS):
            if item != WILDCARD and item not in VERBS:
                raise ValueError(ERROR)
            if item in verbs:
                raise ValueError(ERROR)
            verbs.append(item)
        rule["verbs"] = verbs
    if "resources" in raw:
        rule["resources"] = [_parse_resource(item) for item in _items(raw["resources"], 1, MAX_ITEMS)]
    if "nonResourceURLs" in raw:
        urls = []
        for item in _items(raw["nonResourceURLs"], 1, MAX_ITEMS):
            text = _label(item, 96)
            if not text.startswith("/"):
                raise ValueError(ERROR)
            if text.count(WILDCARD) > 1 or (WILDCARD in text and not text.endswith(WILDCARD)):
                raise ValueError(ERROR)
            if text in urls:
                raise ValueError(ERROR)
            urls.append(text)
        rule["nonResourceURLs"] = urls
    if "resources" in raw and "nonResourceURLs" in raw:
        raise ValueError(ERROR)
    for field in ("namespaces", "users", "groups"):
        if field in raw:
            values = []
            for item in _items(raw[field], 1, MAX_ITEMS):
                text = _label(item, 64) if item != WILDCARD else WILDCARD
                if text in values:
                    raise ValueError(ERROR)
                values.append(text)
            rule[field] = values
    if "omitStages" in raw:
        phases = []
        for item in _items(raw["omitStages"], 0, len(PHASES)):
            if item not in PHASES or item in phases:
                raise ValueError(ERROR)
            phases.append(item)
        rule["omitStages"] = phases
    return rule



def parse_policy(document):
    """Validate one audit policy and normalize every rule."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"apiVersion", "kind", "rules"}:
        raise ValueError(ERROR)
    if document["apiVersion"] != "audit.k8s.io/v1" or document["kind"] != "Policy":
        raise ValueError(ERROR)
    rules = []
    for item in _items(document["rules"], 1, MAX_RULES):
        rules.append(_parse_rule(item))
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "rules": rules,
        "rules_count": len(rules),
    }


def normalize_request(raw):
    """Validate and normalize one audit request record."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    fields = {"stage", "verb", "resource", "nonResourceURL", "user", "object", "responseBody"}
    if set(raw) != fields:
        raise ValueError(ERROR)
    if raw["stage"] not in PHASES:
        raise ValueError(ERROR)
    verb = raw["verb"]
    if not isinstance(verb, str) or verb not in VERBS:
        raise ValueError(ERROR)
    resource = raw["resource"]
    if not isinstance(resource, dict):
        raise ValueError(ERROR)
    if set(resource) != {"group", "resource", "namespace", "name"}:
        raise ValueError(ERROR)
    user = raw["user"]
    if not isinstance(user, dict) or set(user) != {"username", "groups"}:
        raise ValueError(ERROR)
    groups = []
    for item in _items(user["groups"], 0, 8):
        groups.append(_label(item, 64))
    url = raw["nonResourceURL"]
    if not isinstance(url, str) or not url.isascii():
        raise ValueError(ERROR)
    if url and not url.startswith("/"):
        raise ValueError(ERROR)
    if not isinstance(raw["object"], dict) or not isinstance(raw["responseBody"], dict):
        raise ValueError(ERROR)
    return {
        "stage": raw["stage"],
        "verb": verb,
        "resource": {
            "group": _label(resource["group"], 40) if resource["group"] else "",
            "resource": _label(resource["resource"], 40),
            "namespace": _label(resource["namespace"], 40) if resource["namespace"] else "",
            "name": _label(resource["name"], 64) if resource["name"] else "",
        },
        "nonResourceURL": url,
        "user": {"username": _label(user["username"], 64), "groups": groups},
        "object": raw["object"],
        "responseBody": raw["responseBody"],
    }


def _verbs_match(verbs, verb):
    return WILDCARD in verbs or verb in verbs


def _resources_match(resources, request):
    resource = request["resource"]
    for row in resources:
        if row["group"] not in (WILDCARD, resource["group"]):
            continue
        if row["resource"] != WILDCARD and row["resource"] != resource["resource"]:
            continue
        if "resourceNames" in row and resource["name"] not in row["resourceNames"]:
            continue
        return True
    return False


def _urls_match(patterns, url):
    if not url:
        return False
    for pattern in patterns:
        if pattern.endswith(WILDCARD):
            if url.startswith(pattern[:-1]):
                return True
        elif pattern == url:
            return True
    return False


def _namespaces_match(namespaces, request):
    namespace = request["resource"]["namespace"]
    if not namespace:
        return False
    return namespace in namespaces or WILDCARD in namespaces


def _users_match(users, request):
    return request["user"]["username"] in users or WILDCARD in users


def _groups_match(groups, request):
    if WILDCARD in groups:
        return True
    for item in request["user"]["groups"]:
        if item in groups:
            return True
    return False


def _rule_matches(rule, request):
    checks = []
    if "verbs" in rule:
        checks.append(_verbs_match(rule["verbs"], request["verb"]))
    if "resources" in rule:
        checks.append(_resources_match(rule["resources"], request))
    if "nonResourceURLs" in rule:
        checks.append(_urls_match(rule["nonResourceURLs"], request["nonResourceURL"]))
    if "namespaces" in rule:
        checks.append(_namespaces_match(rule["namespaces"], request))
    if "users" in rule:
        checks.append(_users_match(rule["users"], request))
    if "groups" in rule:
        checks.append(_groups_match(rule["groups"], request))
    return all(checks)


def match_rule(parsed, request):
    """Find the first rule that lists every request attribute."""
    if parsed.get("state") != "parsed":
        return parsed
    request = normalize_request(request)
    found = None
    for index, rule in enumerate(parsed["rules"]):
        if _rule_matches(rule, request):
            found = index
            break
    if found is None:
        return {
            "state": "matched",
            "stage": "match",
            "stages": list(STAGES[:3]),
            "index": -1,
            "rule": {"level": "None"},
            "default": True,
            "request": request,
        }
    return {
        "state": "matched",
        "stage": "match",
        "stages": list(STAGES[:3]),
        "index": found,
        "rule": parsed["rules"][found],
        "default": False,
        "request": request,
    }


def _dropped(reason, level):
    return {
        "state": "dropped",
        "stage": "stages",
        "reason": reason,
        "stages": list(STAGES[:4]),
        "level": level,
        "event": None,
    }


def apply_stages(matched, stage):
    """Apply omitStages and the level of the matched rule to one request stage."""
    if stage not in PHASES:
        raise ValueError(ERROR)
    if matched.get("state") != "matched":
        return matched
    if matched["default"]:
        return _dropped("no_rule", "None")
    rule = matched["rule"]
    if stage in rule.get("omitStages", []):
        return _dropped("omit_stage", rule["level"])
    if rule["level"] == "None":
        return _dropped("level_none", rule["level"])
    state = dict(matched)
    state["state"] = "staged"
    state["stage"] = "stages"
    state["stages"] = list(STAGES[:4])
    state["phase"] = stage
    state["level"] = rule["level"]
    return state


def _walk(value, depth):
    if depth > MAX_DEPTH:
        raise ValueError(ERROR)
    if isinstance(value, dict):
        out = {}
        for key in sorted(value):
            text = _label(key, 64)
            if text.lower() in _REDACT_SET:
                out[text] = "REDACTED"
            else:
                out[text] = _walk(value[key], depth + 1)
        return out
    if isinstance(value, list):
        return [_walk(item, depth + 1) for item in value]
    return _text_value(value)


def redact_object(value):
    """Return a deep copy with sensitive keys masked and keys sorted."""
    if not isinstance(value, dict):
        raise ValueError(ERROR)
    return _walk(value, 0)


def _audit_id(request):
    payload = json.dumps(
        {
            "name": request["resource"]["name"],
            "namespace": request["resource"]["namespace"],
            "resource": request["resource"]["resource"],
            "stage": request["stage"],
            "verb": request["verb"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()[:32]


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "level": "",
        "rule": -1,
        "event": None,
    }


def run_audit(policy, request):
    """Drive parse, request, match, stages and emit over one audit record."""
    try:
        parsed = parse_policy(policy)
    except ValueError:
        return _reject("parse", "malformed_policy")
    try:
        clean = normalize_request(request)
    except ValueError:
        return _reject("request", "malformed_request")
    try:
        matched = match_rule(parsed, clean)
    except ValueError:
        return _reject("match", "match_failed")
    try:
        staged = apply_stages(matched, clean["stage"])
    except ValueError:
        return _reject("stages", "stage_denied")
    if staged["state"] == "dropped":
        return staged
    level = staged["level"]
    event = {
        "auditID": _audit_id(clean),
        "level": level,
        "stage": clean["stage"],
        "verb": clean["verb"],
        "user": dict(clean["user"]),
        "resource": dict(clean["resource"]),
        "rule": staged["index"],
        "object": None,
        "response": None,
    }
    if level in ("Request", "RequestResponse"):
        event["object"] = redact_object(clean["object"])
    if level == "RequestResponse":
        event["response"] = redact_object(clean["responseBody"])
    return {
        "state": "emitted",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "level": level,
        "rule": staged["index"],
        "event": event,
    }
