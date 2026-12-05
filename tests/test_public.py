"""Public acceptance tests for audit policy review."""

from __future__ import annotations

import pytest

from auditpol import (
    STAGES,
    apply_stages,
    match_rule,
    normalize_request,
    parse_policy,
    profile,
    redact_object,
    run_audit,
)

API = "audit.k8s.io/v1"


def rule(level="Request", **fields):
    body = {"level": level}
    body.update(fields)
    return body


def policy(rules=None):
    if rules is None:
        rules = [rule("Request", verbs=["create", "update"], resources=[{"group": "apps", "resource": "deployments"}])]
    return {"apiVersion": API, "kind": "Policy", "rules": rules}


def request(
    stage="RequestReceived",
    verb="create",
    group="apps",
    resource="deployments",
    namespace="prod",
    name="web",
    url="",
    username="alice",
    groups=("dev",),
    body=None,
    response=None,
):
    return {
        "stage": stage,
        "verb": verb,
        "resource": {"group": group, "resource": resource, "namespace": namespace, "name": name},
        "nonResourceURL": url,
        "user": {"username": username, "groups": list(groups)},
        "object": {"metadata": {"name": name}, "spec": {"replicas": 2}} if body is None else body,
        "responseBody": {"code": 200} if response is None else response,
    }


def test_profile_and_policy_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["levels"] == ["None", "Metadata", "Request", "RequestResponse"]
    assert front["phases"] == ["RequestReceived", "ResponseStarted", "ResponseComplete", "Panic"]
    assert front["max_rules"] == 12 and front["max_depth"] == 4
    assert parse_policy(policy())["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_policy(policy([rule("Verbose")]))

    with pytest.raises(ValueError):
        parse_policy(policy([rule("Request", resources=[{"group": "", "resource": "pods"}], nonResourceURLs=["/healthz"])]))

    with pytest.raises(ValueError):
        parse_policy(policy([rule("Request", verbs=["CREATE"])]))

    with pytest.raises(ValueError):
        parse_policy(policy([rule("Request", omitStages=["Finished"])]))

    with pytest.raises(ValueError):
        parse_policy(policy([rule("None")] * 13))

    with pytest.raises(ValueError):
        normalize_request(request(verb="GET"))


def test_rule_criteria_are_conjunctive():
    rules = [
        rule("Metadata", verbs=["create"], namespaces=["prod"]),
        rule("Request", verbs=["create"]),
    ]
    parsed = parse_policy(policy(rules))
    matched = match_rule(parsed, request(namespace="dev"))
    assert matched["index"] == 1 and matched["rule"]["level"] == "Request"

    wild = parse_policy(policy([rule("Metadata", verbs=["*"])]))
    assert match_rule(wild, request(verb="get"))["index"] == 0

    named = parse_policy(
        policy([rule("Metadata", verbs=["get"], resources=[{"group": "", "resource": "secrets", "resourceNames": ["db"]}])])
    )
    assert match_rule(named, request(verb="get", group="", resource="secrets", name="db"))["index"] == 0
    assert match_rule(named, request(verb="get", group="", resource="secrets", name="other"))["default"] is True

    urls = parse_policy(policy([rule("Metadata", nonResourceURLs=["/healthz*"])]))
    assert match_rule(urls, request(url="/healthz/ready"))["index"] == 0
    assert match_rule(urls, request(url="/metrics"))["default"] is True


def test_first_match_and_missing_namespace():
    rules = [
        rule("Metadata", verbs=["get"]),
        rule("RequestResponse", verbs=["get"]),
    ]
    parsed = parse_policy(policy(rules))
    matched = match_rule(parsed, request(verb="get"))
    assert matched["index"] == 0 and matched["rule"]["level"] == "Metadata"

    scoped = parse_policy(policy([rule("Metadata", verbs=["get"], namespaces=["prod"])]))
    assert match_rule(scoped, request(verb="get", namespace=""))["default"] is True
    assert match_rule(scoped, request(verb="get", namespace="prod"))["index"] == 0

    users = parse_policy(policy([rule("Metadata", verbs=["get"], groups=["sre", "ops"])]))
    assert match_rule(users, request(verb="get", groups=("dev", "ops")))["index"] == 0
    assert match_rule(users, request(verb="get", groups=("dev",)))["default"] is True


def test_stage_omission_and_none_level():
    parsed = parse_policy(
        policy(
            [
                rule("Metadata", verbs=["get"], omitStages=["RequestReceived", "Panic"]),
                rule("None", verbs=["list"]),
            ]
        )
    )
    omitted = apply_stages(match_rule(parsed, request(verb="get", stage="RequestReceived")), "RequestReceived")
    assert omitted["state"] == "dropped" and omitted["reason"] == "omit_stage"
    assert omitted["stages"] == list(STAGES[:4])

    kept = apply_stages(match_rule(parsed, request(verb="get", stage="ResponseComplete")), "ResponseComplete")
    assert kept["state"] == "staged" and kept["level"] == "Metadata"

    silent = apply_stages(match_rule(parsed, request(verb="list")), "RequestReceived")
    assert silent["state"] == "dropped" and silent["reason"] == "level_none"

    unmatched = apply_stages(match_rule(parsed, request(verb="patch")), "RequestReceived")
    assert unmatched["state"] == "dropped" and unmatched["reason"] == "no_rule"

    with pytest.raises(ValueError):
        apply_stages(kept, "Finished")


def test_redaction_and_event_shape():
    masked = redact_object({"spec": {"Token": "abc", "token": "abc"}, "list": [{"password": "p"}, 3]})
    assert masked == {"list": [{"password": "REDACTED"}, 3], "spec": {"Token": "REDACTED", "token": "REDACTED"}}

    deep = redact_object({"a": {"b": {"c": {"password": "x"}}}})
    assert deep == {"a": {"b": {"c": {"password": "REDACTED"}}}}

    with pytest.raises(ValueError):
        redact_object({"a": {"b": {"c": {"d": {"e": 1}}}}})

    parsed = parse_policy(policy([rule("RequestResponse", verbs=["create"])]))
    first = run_audit(policy([rule("RequestResponse", verbs=["create"])]), request())
    assert first["state"] == "emitted" and first["stages"] == list(STAGES)
    assert first["event"]["object"] == {"metadata": {"name": "web"}, "spec": {"replicas": 2}}
    assert first["event"]["response"] == {"code": 200}

    later = run_audit(
        policy([rule("RequestResponse", verbs=["create"])]),
        request(stage="ResponseComplete"),
    )
    assert later["event"]["auditID"] != first["event"]["auditID"]

    meta = run_audit(policy([rule("Metadata", verbs=["create"])]), request())
    assert meta["event"]["object"] is None and meta["event"]["response"] is None
