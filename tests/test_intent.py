"""Offline tests for the web UI's natural-language router + scope guard.
No Ollama, no FastAPI, no network — just the routing logic and Scope."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.scope import Scope
from webserver_intent import classify, extract_target

SCOPE = Scope(cidrs=["127.0.0.1/32", "172.30.0.0/24"],
              hosts=["juice.acme.lab", "localhost", "127.0.0.1"])


def test_plain_question_is_chat():
    i = classify("How do I test for SQL injection in a login form?", SCOPE)
    assert i.mode == "chat"


def test_question_mentioning_a_url_stays_chat_without_a_verb():
    # merely naming a host in a question must not hijack into an attack
    i = classify("what does the response from juice.acme.lab look like normally?", SCOPE)
    assert i.mode == "chat"


def test_pentest_verb_plus_in_scope_target():
    # localhost resolves in any environment; juice.acme.lab works on the lab where
    # DNS/hosts resolves it into the 172.30.0.0/24 range.
    i = classify("pentest http://localhost:3000", SCOPE)
    assert i.mode == "pentest"
    assert i.base == "http://localhost:3000"
    assert i.scoped_ip is not None           # proved in-scope

    # name parsing still works even where DNS can't resolve the lab host
    j = classify("pentest http://juice.acme.lab:3000", SCOPE)
    assert j.mode == "pentest" and j.base == "http://juice.acme.lab:3000"


def test_bare_url_is_treated_as_launch():
    i = classify("http://localhost:5000", SCOPE)
    assert i.mode == "pentest" and i.scoped_ip is not None


def test_out_of_scope_is_refused():
    i = classify("pentest https://example.com", SCOPE)
    assert i.mode == "pentest"
    assert i.scoped_ip is None               # NOT launched
    assert "out of scope" in i.note.lower()


def test_verb_without_target_asks_for_one():
    i = classify("can you run a pentest for me?", SCOPE)
    assert i.mode == "pentest_needs_target"


def test_options_parsed():
    i = classify("scan localhost:5000 aggressively with pro tools as admin:pass123 for sqli and idor", SCOPE)
    assert i.options.get("pro") is True
    assert i.options.get("pro_aggressive") is True
    assert i.options.get("creds") == "admin:pass123"
    assert set(i.options.get("only_classes", [])) >= {"sqli", "idor"}


def test_target_extraction_prefers_url():
    assert extract_target("go after http://10.0.0.5:8080/app and ignore notes.md") == "http://10.0.0.5:8080/app"
    assert extract_target("hit 127.0.0.1:3000 now") == "127.0.0.1:3000"
    assert extract_target("no target here, just a question") is None


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = 0
    for fn in fns:
        try:
            fn(); print(f"  PASS  {fn.__name__}"); passed += 1
        except Exception:
            print(f"  FAIL  {fn.__name__}"); traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
