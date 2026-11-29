"""T7: Mellum2 client against a local mock server. No real network, no real key."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from airgap import mellum
from airgap.model import Candidate, Cluster, FileInfo, RepoProfile
from airgap.util import Deadline

FAKE_KEY = "sk-canary-0123456789abcdef-NOT-A-REAL-KEY"


class Mock:
    """Scripted server. ``script`` entries: dict(status, body, headers, delay) or a callable(prompt) -> dict.
    The last entry repeats."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []          # parsed request bodies
        self.auth = []
        self.lock = threading.Lock()
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # silence
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n))
                with mock.lock:
                    mock.calls.append(body)
                    mock.auth.append(self.headers.get("Authorization"))
                    i = min(len(mock.calls) - 1, len(mock.script) - 1)
                    spec = mock.script[i]
                if callable(spec):
                    spec = spec(body["messages"][0]["content"])
                if spec.get("delay"):
                    time.sleep(spec["delay"])
                data = spec.get("raw")
                if data is None:
                    data = json.dumps(spec.get("body", {})).encode()
                try:
                    self.send_response(spec.get("status", 200))
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    for k, v in spec.get("headers", {}).items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(data)
                except OSError:
                    pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def ok(text, tokens=100, headers=None):
    return {"status": 200, "headers": headers or {},
            "body": {"choices": [{"message": {"content": text}}], "usage": {"total_tokens": tokens}}}


@pytest.fixture
def server():
    made = []

    def make(script):
        m = Mock(script)
        made.append(m)
        return m

    yield make
    for m in made:
        m.close()


@pytest.fixture
def env(monkeypatch):
    def setup(mock=None, key=FAKE_KEY, **extra):
        for k in ("MELLUM_KEY", "MELLUM_URL", "MELLUM_MODEL", "GATEWAY_CACHE_DIR", "GATEWAY_RPM", "GATEWAY_TPM",
                  "GATEWAY_MAX_PARALLEL", "GATEWAY_BUDGET_S"):
            monkeypatch.delenv(k, raising=False)
        if key:
            monkeypatch.setenv("MELLUM_KEY", key)
        if mock is not None:
            monkeypatch.setenv("MELLUM_URL", mock.url)
        monkeypatch.setenv("GATEWAY_RPM", "6000")
        monkeypatch.setenv("GATEWAY_TPM", "100000000")
        monkeypatch.setenv("GATEWAY_VOTES", "1")          # one verdict per value unless a test asks for the vote
        for k, v in extra.items():
            monkeypatch.setenv(k, str(v))
    return setup


def make_client(budget=60.0, finalize=60.0, **kw):
    now = time.monotonic()
    d = Deadline(t0=now)
    d.mellum_end = now + budget
    d.finalize_at = now + finalize
    sleeps = []

    def fake_sleep(s):
        sleeps.append(s)
        time.sleep(min(s, 0.02))

    c = mellum.Client(d, sleep=fake_sleep, **kw)
    c.margin = 0.0
    c.sleeps = sleeps
    return c


# ---------------------------------------------------------------------------------------- fixtures for judge

def repo(n_lines=40):
    text = "\n".join(f"line{i} = 'value{i}'" for i in range(1, n_lines + 1)) + "\n"
    fi = FileInfo(rel="app/conf.py", raw=text.encode(), text=text, fmt="code", role="source")
    starts, pos = [], 0
    for ln in text.split("\n")[:-1]:
        starts.append(pos)
        pos += len(ln) + 1
    fi.line_starts = starts
    return fi


def make_clusters(fi, lines):
    cands, clusters = [], []
    for i, ln in enumerate(lines):
        val = f"value{ln}"
        s, _ = fi.line_span(ln)
        col = fi.text.index(val, s) - s + 1
        cands.append(Candidate(file=fi.rel, start=s + col - 1, end=s + col - 1 + len(val), value=val, kind="credential",
                               line=ln, col=col, id=i))
        clusters.append(Cluster(key=f"k{i}", members=[i], representatives=[i], priority=100 - i))
    return clusters, cands


def judge(client, fi, lines):
    clusters, cands = make_clusters(fi, lines)
    return clusters, mellum.judge(client, clusters, cands, {fi.rel: fi}, RepoProfile())


# ---------------------------------------------------------------------------------------- tests

def test_no_key_disabled(env):
    env(None, key=None)
    c = make_client()
    assert c.enabled is False
    assert c.complete("x", 10) is None
    assert mellum.extract_profile(c, "policy") is None
    fi = repo()
    cl, r = judge(c, fi, [3, 5])
    assert r.verdicts == {} and r.extras == []


def test_happy_path(env, server):
    m = server([ok("1: SECRET\n2: safe\n", tokens=321)])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [3, 20])
    assert r.verdicts == {"k0": "SECRET", "k1": "SAFE"}
    assert r.usage_tokens == 321
    body = m.calls[0]
    assert body["temperature"] == 0 and body["max_tokens"] == mellum._max_tokens(2, True, mellum.CTX_RADIUS)
    assert body["model"] == mellum.DEFAULT_MODEL
    assert m.auth[0] == "Bearer " + FAKE_KEY
    prompt = body["messages"][0]["content"]
    assert "FILE app/conf.py" in prompt and "[2] «value20»" in prompt
    assert "chat_template_kwargs" not in body                       # thinking stays on by default


def test_prompt_shape(env, server):
    m = server([ok("1: SAFE")])
    env(m)
    c = make_client()
    fi = repo()
    prof = RepoProfile(internal_zones={"corp.example"}, fictional_people={"Jo Test"})
    clusters, cands = make_clusters(fi, [10])
    cands[0].decoded = "decoded-form"
    mellum.judge(c, clusters, cands, {fi.rel: fi}, prof)
    prompt = m.calls[0]["messages"][0]["content"]
    assert "internal zones: corp.example" in prompt and "fictional people: Jo Test" in prompt
    assert "(decodes to: decoded-form)" in prompt
    # five lines before and after the value in the first verdict
    assert "line5" in prompt and "line15" in prompt and "line4" not in prompt and "line16" not in prompt
    assert "EXAMPLES" not in prompt and len(prompt) < 1300          # rules, facts, one item with its lines, format


def test_prompt_without_context_shows_the_line_alone(env, server, monkeypatch):
    monkeypatch.setenv("GATEWAY_CTX", "0")
    m = server([ok("1: SAFE")])
    env(m)
    fi = repo()
    clusters, cands = make_clusters(fi, [10])
    mellum.judge(make_client(), clusters, cands, {fi.rel: fi}, RepoProfile())
    prompt = m.calls[0]["messages"][0]["content"]
    assert "line9" not in prompt and "line11" not in prompt


def test_429_retry_after(env, server):
    m = server([{"status": 429, "headers": {"Retry-After": "1"}, "body": {}}, ok("1: SECRET")])
    env(m)
    c = make_client()
    t = time.monotonic()
    text = c.complete("p", 100)
    assert text == "1: SECRET" and len(m.calls) == 2
    assert time.monotonic() - t >= 0.9      # honoured Retry-After through the limiter's sleep


def test_429_beyond_deadline_gives_up(env, server):
    m = server([{"status": 429, "headers": {"Retry-After": "30"}, "body": {}}])
    env(m)
    c = make_client(budget=5.0)
    assert c.complete("p", 100) is None
    assert len(m.calls) == 1


def test_5xx_backoff_three_attempts(env, server):
    m = server([{"status": 503, "body": {}}, {"status": 500, "body": {}}, ok("1: SAFE")])
    env(m)
    c = make_client()
    assert c.complete("p", 100) == "1: SAFE"
    assert c.sleeps == [2.0, 4.0] and len(m.calls) == 3


def test_5xx_gives_up_after_three(env, server):
    m = server([{"status": 502, "body": {}}])
    env(m)
    c = make_client()
    assert c.complete("p", 100) is None
    assert len(m.calls) == 3


def test_client_error_no_retry(env, server):
    m = server([{"status": 401, "body": {"error": "bad key"}}])
    env(m)
    c = make_client()
    assert c.complete("p", 100) is None and len(m.calls) == 1


def test_timeout_is_network_error(env, server):
    m = server([{"delay": 3.0, **ok("late")}, ok("1: SAFE")])
    env(m)
    c = make_client(budget=60, finalize=2.5)     # timeout = 2.5 s, server answers after 3 s
    t = time.monotonic()
    text = c.complete("p", 100)
    assert time.monotonic() - t < 12
    assert text is None or text == "1: SAFE"      # first attempt timed out; later attempts may find no time left
    assert len(m.calls) >= 1


def test_network_error(env):
    class M:
        url = "http://127.0.0.1:9"   # discard port, connection refused
    env(M())
    c = make_client()
    assert c.complete("p", 10) is None
    assert c.sleeps == [2.0, 4.0]


def test_empty_answer_single_item_gets_no_verdict(env, server):
    """A value the thinking loops over is not asked again (neither with more tokens nor without thinking):
    no verdict, so it is masked fail-closed."""
    m = server([ok(""), ok("1: SAFE")])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [4])
    assert r.verdicts == {} and len(m.calls) == 1
    assert m.calls[0]["max_tokens"] == mellum._max_tokens(1, True, mellum.CTX_RADIUS)


def test_empty_answer_then_split(env, server):
    def script(prompt):
        n = prompt.count("\n[")      # candidate lines start with "[n]"
        return ok("") if n > 2 else ok("\n".join(f"{i}: SAFE" for i in range(1, n + 1)))
    m = server([script])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [2, 4, 6, 8])
    assert set(r.verdicts) == {"k0", "k1", "k2", "k3"}
    assert all(v == "SAFE" for v in r.verdicts.values())
    assert len(m.calls) == 3       # full, then two halves; never the same batch again with more tokens


def test_think_block_only_is_empty(env, server):
    m = server([ok("<think>endless reasoning"), ok("<think>x</think>\n1: SAFE")])
    env(m)
    c = make_client()
    assert c.ask("p", 100) == "1: SAFE"


def test_garbage_answer(env, server):
    m = server([ok("I think the values look fine to me!"), {"status": 200, "raw": b"<html>not json"}])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [3])
    assert r.verdicts == {}
    assert mellum.parse_answer("???", 3) == ({}, [])


def test_partial_and_missing(env, server):
    m = server([ok("1: SECRET\n3: SAFE\n")])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [2, 4, 6])
    assert r.verdicts == {"k0": "SECRET", "k2": "SAFE"}      # k1 missing -> no verdict (caller fails closed)


def test_contradiction_is_secret(env, server):
    m = server([ok("1: SAFE\n1: SECRET\n2: safe\n2: SAFE\n")])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [2, 4])
    assert r.verdicts == {"k0": "SECRET", "k1": "SAFE"}


def test_parser_formats():
    v, _ = mellum.parse_answer("[1]: secret\n2 - SAFE (public host)\n 3: **SECRET**\n4) safe\n9: SECRET\n0: SAFE", 4)
    assert v == {1: "SECRET", 2: "SAFE", 3: "SECRET", 4: "SAFE"}      # out-of-range numbers ignored


def test_plus_lines_verbatim_only(env, server):
    m = server([ok("1: SAFE\n+ L6: value6\n+ L6: not-on-the-line\n+ L30: value30\n")])
    env(m)
    c = make_client()
    fi = repo()
    _, r = judge(c, fi, [6])           # only L6 was shown -> L30 is outside
    assert ("app/conf.py", 6, "value6") in r.extras
    assert all(e[2] != "not-on-the-line" and e[1] != 30 for e in r.extras)


def test_deadline_already_passed(env, server):
    m = server([ok("1: SAFE")])
    env(m)
    c = make_client(budget=-1.0)
    assert c.complete("p", 10) is None
    fi = repo()
    _, r = judge(c, fi, [3])
    assert r.verdicts == {} and m.calls == []


def test_cache_hit(env, server, tmp_path):
    m = server([ok("1: SECRET", tokens=50)])
    env(m, GATEWAY_CACHE_DIR=tmp_path / "cache")
    c = make_client()
    assert c.complete("same prompt", 100) == "1: SECRET"
    c2 = make_client()
    assert c2.complete("same prompt", 100) == "1: SECRET"
    assert len(m.calls) == 1 and c2.usage_tokens == 0
    files = list((tmp_path / "cache").iterdir())
    assert len(files) == 1 and FAKE_KEY not in files[0].read_text()


def test_no_cache_without_env(env, server, tmp_path):
    m = server([ok("a"), ok("a")])
    env(m)
    c = make_client()
    c.complete("p", 10)
    c.complete("p", 10)
    assert len(m.calls) == 2


def test_headers_update_limits(env, server):
    hdr = {"x-ratelimit-limit-requests": "3", "x-ratelimit-remaining-requests": "0",
           "x-ratelimit-limit-tokens": "7000", "x-ratelimit-remaining-tokens": "6000"}
    m = server([ok("1: SAFE", headers=hdr)])
    env(m)
    c = make_client()
    c.complete("p", 10)
    assert c._rq.cap == 3 and c._rq.level <= 0.5
    assert c._tk.cap == 7000 * mellum.TPM_SHARE and c._tk.level <= 6000 - 7000 * (1 - mellum.TPM_SHARE)


def test_limiter_waits_when_empty(env, server):
    m = server([ok("a")])
    env(m, GATEWAY_RPM=60)           # 1 request per second
    c = make_client()
    c._rq.level = 0.0
    t = time.monotonic()
    c.complete("p", 10)
    assert c.sleeps and time.monotonic() - t < 5


def test_parallel_cap(env, server):
    active = {"n": 0, "max": 0}
    lock = threading.Lock()

    def slow(prompt):
        with lock:
            active["n"] += 1
            active["max"] = max(active["max"], active["n"])
        time.sleep(0.15)
        with lock:
            active["n"] -= 1
        return ok("1: SAFE")
    m = server([slow])
    env(m, GATEWAY_MAX_PARALLEL=2)
    c = make_client()
    ths = [threading.Thread(target=c.complete, args=(f"p{i}", 10)) for i in range(6)]
    [t.start() for t in ths]
    [t.join() for t in ths]
    assert active["max"] == 2 and len(m.calls) == 6


def test_batching_is_deterministic_and_bounded(env, server):
    m = server([lambda p: ok("\n".join(f"{i}: SAFE" for i in range(1, 40))), ])
    env(m)
    c = make_client()
    fi = repo(n_lines=120)
    lines = list(range(2, 112, 3))                 # 37 items in one file -> 4 balanced batches
    clusters, cands = make_clusters(fi, lines)
    r1 = mellum.judge(c, clusters, cands, {fi.rel: fi}, RepoProfile())
    sizes1 = sorted(len(x["messages"][0]["content"].split("\n[")) - 1 for x in m.calls)
    assert len(r1.verdicts) == 37 and all(8 <= s <= 15 for s in sizes1)
    first = sorted(x["messages"][0]["content"] for x in m.calls)
    m.calls.clear()
    c2 = make_client()
    mellum.judge(c2, clusters, cands, {fi.rel: fi}, RepoProfile())
    assert sorted(x["messages"][0]["content"] for x in m.calls) == first


def test_small_files_are_packed(env, server):
    m = server([lambda p: ok("\n".join(f"{i}: SAFE" for i in range(1, 30)))])
    env(m)
    c = make_client()
    files, cands, clusters = {}, [], []
    for f in range(5):
        fi = repo()
        fi.rel = f"d/f{f}.py"
        files[fi.rel] = fi
        cl, cd = make_clusters(fi, [3, 9])
        for i, (a, b) in enumerate(zip(cl, cd)):
            b.id = len(cands)
            a.key, a.members, a.representatives = f"f{f}k{i}", [b.id], [b.id]
            cands.append(b)
            clusters.append(a)
    r = mellum.judge(c, clusters, cands, files, RepoProfile())
    assert len(r.verdicts) == 10 and len(m.calls) == 2          # 10 values: two balanced requests
    prompts = sorted(x["messages"][0]["content"] for x in m.calls)
    assert all(p.count("\nFILE ") + p.startswith("FILE ") >= 2 for p in prompts)      # several files per request
    assert any("FILE d/f0.py" in p for p in prompts) and any("FILE d/f4.py" in p for p in prompts)


def test_long_line_is_cut_around_candidate(env, server):
    m = server([ok("1: SECRET")])
    env(m)
    c = make_client()
    text = "x = '" + "a" * 5000 + "TARGETVALUE" + "b" * 5000 + "'\n"
    fi = FileInfo(rel="big.py", raw=text.encode(), text=text, fmt="code", line_starts=[0])
    s = text.index("TARGETVALUE")
    cand = Candidate(file="big.py", start=s, end=s + 11, value="TARGETVALUE", line=1, col=s + 1, id=0)
    cl = Cluster(key="k", members=[0], representatives=[0])
    r = mellum.judge(c, [cl], [cand], {"big.py": fi}, RepoProfile())
    prompt = m.calls[0]["messages"][0]["content"]
    assert r.verdicts == {"k": "SECRET"} and len(prompt) < 9000


def test_extract_profile(env, server):
    answer = ("Sure!\n```json\n{\"internal_zones\": [\"corp.example\"], \"own_cidrs\": \"10.9.0.0/16\", "
              "\"fictional_people\": [\"Ann Test\", 5], \"bogus\": 1}\n```\nHope this helps. {not json}")
    m = server([ok(answer)])
    env(m)
    c = make_client()
    d = mellum.extract_profile(c, "The zone corp.example is internal.")
    assert d["internal_zones"] == ["corp.example"] and d["own_cidrs"] == ["10.9.0.0/16"]
    assert d["fictional_people"] == ["Ann Test"] and d["public_exceptions"] == [] and "bogus" not in d
    assert "corp.example is internal" in m.calls[0]["messages"][0]["content"]


def test_extract_profile_failure(env, server):
    m = server([ok("no json here")])
    env(m)
    c = make_client()
    assert mellum.extract_profile(c, "text") is None
    assert mellum.extract_profile(c, "   ") is None
    assert mellum.parse_profile('{"a": 1}') is None


def test_url_variants():
    e = mellum.Client._endpoint
    assert e("https://h.example") == "https://h.example/v1/chat/completions"
    assert e("https://h.example/v1/") == "https://h.example/v1/chat/completions"
    assert e("https://h.example/v1/chat/completions") == "https://h.example/v1/chat/completions"


def test_key_never_in_stderr(env, server, capsys, tmp_path):
    m = server([{"status": 500, "body": {"echo": FAKE_KEY}}, ok("1: SECRET"), {"status": 429, "body": {}, "headers": {"Retry-After": "0"}}])
    env(m, GATEWAY_CACHE_DIR=tmp_path)
    c = make_client()
    fi = repo()
    judge(c, fi, [3])
    mellum.extract_profile(c, "zone x is internal")
    c.complete("p", 10)
    class Dead:
        url = "http://127.0.0.1:9"
    env(Dead())
    make_client().complete("q", 10)
    err = capsys.readouterr().err
    assert err and FAKE_KEY not in err and "sk-canary" not in err
    for p in tmp_path.iterdir():
        assert FAKE_KEY not in p.read_text()


# ---- compact prompt, thinking switch and overflow (added after measuring the live model)

def _items(n):
    fi = repo(n_lines=max(40, n + 1))
    clusters, cands = make_clusters(fi, list(range(1, n + 1)))
    return [mellum._Item(cl, [c]) for cl, c in zip(clusters, cands)]


def test_batches_all_thinking_when_budget_allows():
    b = mellum._make_batches(_items(40), max_requests=5)
    assert [len(x) for x, _ in b] == [8] * 5 and all(t for _, t in b)


def test_batches_overflow_goes_without_thinking():
    b = mellum._make_batches(_items(100), max_requests=4)          # 100 items would need 7 thinking requests
    think = [x for x, t in b if t]
    plain = [x for x, t in b if not t]
    assert len(b) <= 4 and think and plain
    assert sum(map(len, think)) + sum(map(len, plain)) == 100       # everybody gets a verdict
    assert think[0][0].cluster.key == "k0"                          # the most urgent items get the thinking


def test_batches_mode_on_leaves_overflow_unasked():
    b = mellum._make_batches(_items(100), max_requests=2, mode="on")
    assert all(t for _, t in b) and sum(len(x) for x, _ in b) == 2 * mellum.BATCH_MAX


def test_batches_beyond_any_budget_stay_unasked():
    b = mellum._make_batches(_items(500), max_requests=2)
    assert len(b) == 2 and sum(len(x) for x, _ in b) == 2 * mellum.NOTHINK_BATCH


def test_mode_off_sends_the_no_thinking_switch(env, server, monkeypatch):
    m = server([ok("1: SECRET\n2: SAFE\n")])
    env(m)
    monkeypatch.setenv("GATEWAY_THINK", "off")
    _, r = judge(make_client(), repo(), [3, 20])
    assert r.verdicts == {"k0": "SECRET", "k1": "SAFE"}
    assert m.calls[0]["chat_template_kwargs"] == {"enable_thinking": False}
    assert m.calls[0]["max_tokens"] == 12 * 2 + 100


def test_rejected_no_thinking_switch_falls_back_to_thinking(env, server, monkeypatch):
    m = server([{"status": 400, "headers": {}, "body": {"error": "unknown parameter"}}, ok("1: SAFE\n")])
    env(m)
    monkeypatch.setenv("GATEWAY_THINK", "off")
    c = make_client()
    _, r = judge(c, repo(), [3])
    assert r.verdicts == {"k0": "SAFE"} and c.nothink_ok is False
    assert "chat_template_kwargs" not in m.calls[1] and m.calls[1]["max_tokens"] == mellum.MT_ITEM + mellum.MT_BASE


def test_scoped_ratelimit_headers_are_read(env, server):
    hdr = {"x-ratelimit-api_key-limit-tokens": "50000", "x-ratelimit-api_key-remaining-tokens": "1200",
           "x-ratelimit-team-limit-tokens": "2000000", "x-ratelimit-team-remaining-tokens": "1990000",
           "x-ratelimit-api_key-limit-requests": "10", "x-ratelimit-api_key-remaining-requests": "3"}
    m = server([ok("1: SAFE", headers=hdr)])
    env(m)
    c = make_client()
    judge(c, repo(), [3])
    assert c._tk.cap == 50000 * mellum.TPM_SHARE and c._tk.level == 0 and c._rq.level <= 3   # 1200 left is inside the reserve


def test_runaway_thinking_is_bounded(env, server):
    """A batch whose thinking never ends costs a bounded number of requests; its values stay without verdict."""
    holder = {}

    def script(prompt):
        body = holder["m"].calls[-1]                         # one batch -> requests arrive one after the other
        if "chat_template_kwargs" not in body:
            return ok("")                                    # thinking always runs out
        return ok("\n".join(f"{i}: SAFE" for i in range(1, prompt.count("\n[") + 1)))
    m = holder["m"] = server([script])
    env(m)
    c = make_client()
    _, r = judge(c, repo(), list(range(2, 14)))             # 12 items: 2 + 4 thinking requests, then none
    assert r.verdicts == {} and len(m.calls) == 6
    assert not any("chat_template_kwargs" in x for x in m.calls)


def test_profile_call_runs_without_thinking(env, server):
    m = server([ok('{"internal_zones": ["corp.example"], "fictional_people": []}')])
    env(m)
    d = mellum.extract_profile(make_client(), "The zone corp.example is internal.")
    assert d["internal_zones"] == ["corp.example"]
    assert m.calls[0]["chat_template_kwargs"] == {"enable_thinking": False} and m.calls[0]["max_tokens"] == 600


# ---------------------------------------------------------------------------------------------------- votes

def test_three_votes_from_three_views_decide_by_majority(env, server):
    def script(prompt):
        lines = sum(1 for ln in prompt.split("\n") if ln.startswith("      line"))
        return ok("1: SAFE" if lines == 0 else "1: SECRET")     # the line alone -> SAFE, with context -> SECRET
    m = server([script])
    env(m, GATEWAY_VOTES=3)
    _, r = judge(make_client(), repo(), [20])
    seen = sorted(sum(1 for ln in x["messages"][0]["content"].split("\n") if ln.startswith("      line"))
                  for x in m.calls)
    assert seen == [0, 6, 10]                                    # the views of VOTE_RADII = (5, 0, 3)
    assert r.verdicts == {"k0": "SECRET"}
    widest = max(m.calls, key=lambda x: x["messages"][0]["content"].count("\n      line"))
    assert widest["max_tokens"] == max(x["max_tokens"] for x in m.calls) > min(x["max_tokens"] for x in m.calls)


def test_votes_combine():
    c = mellum._combine
    assert c(["SAFE", "SAFE", "SECRET"]) == "SAFE" and c(["SAFE", "SECRET", "SECRET"]) == "SECRET"
    assert c(["SAFE", "SECRET"]) == "SECRET" and c(["SAFE", "SAFE"]) == "SAFE"      # two must agree on SAFE
    assert c(["SAFE"]) == "SAFE" and c(["SECRET"]) == "SECRET" and c([]) == ""
    assert c([mellum.LOOP]) == "" and c(["SAFE", mellum.LOOP, mellum.LOOP]) == ""    # masked, but not confirmed
    assert c(["SAFE", mellum.LOOP, "SAFE"]) == "SAFE"


def test_votes_only_as_far_as_the_request_budget_goes(env, server):
    m = server([lambda prompt: ok("\n".join(f"{i}: SAFE" for i in range(1, prompt.count("\n[") + 1)))])
    env(m, GATEWAY_VOTES=3)
    c = make_client(budget=40.0)                # 40 s: 3 requests by the token rate
    _, r = judge(c, repo(), list(range(2, 18)))  # 16 items = 2 first-vote requests, 1 spare: not enough for a pair
    assert len(m.calls) == 2 and len(r.verdicts) == 16
