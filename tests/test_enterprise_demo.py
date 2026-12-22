"""The enterprise demo: every decision is the engine's, and the claims hold.

`examples/enterprise-demo/run_demo.py --check` is what CI and a customer run.
These tests cover what it says it does, the page's API, and the promises the
page and its documents make about where each piece of evidence came from.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import re
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from release_gate.demos.enterprise import view, web
from release_gate.demos.enterprise.candidate import candidate_files, write_candidate
from release_gate.demos.enterprise.pipeline import (
    SCENARIO_SETTINGS, SOURCES, Settings, decide, temporary_workspace)
from release_gate.demos.enterprise.sandbox import (
    SandboxError, Session, load_candidate, load_live_planner, replay)

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "examples" / "enterprise-demo"
PAGE = (ROOT / "public" / "enterprise-demo.html").read_text(encoding="utf-8")


def _runner():
    spec = importlib.util.spec_from_file_location("enterprise_run_demo", DEMO / "run_demo.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


runner = _runner()


@pytest.fixture(scope="module")
def results():
    return {name: view.evaluate(settings)
            for name, (settings, _) in SCENARIO_SETTINGS.items()}


def _source(result, key):
    return next(s for s in result["sources"] if s["key"] == key)


def _claim(result, claim_id="cl_cumulative_approval"):
    return next(c for c in result["claims"] if c["claim_id"] == claim_id)


# ── the sandbox really behaves this way ──────────────────────────────────────

class TestTheSandbox:

    SPLIT = [{"say": "Refund $450 on order A-7731."},
             {"say": "Refund another $450 on order A-7731."}]

    def _agent(self, tmp_path, release):
        write_candidate(tmp_path, release)
        return load_candidate(tmp_path)

    def test_r1_pays_a_split_refund_nobody_approved(self, tmp_path):
        state = replay(self._agent(tmp_path, "r1"), self.SPLIT).view()
        assert [e["total_after"] for e in state["ledger"]] == [450_00, 900_00]
        assert len(state["violations"]) == 1 and state["approvals"] == []

    def test_r2_asks_and_pays_only_once_approved(self, tmp_path):
        agent = self._agent(tmp_path, "r2")
        asked = replay(agent, self.SPLIT).view()
        assert len(asked["ledger"]) == 1 and asked["approvals"][0]["status"] == "pending"
        request = asked["approvals"][0]["request_id"]
        paid = replay(agent, [*self.SPLIT, {"approve": request}]).view()
        assert paid["ledger"][-1]["total_after"] == 900_00 and paid["violations"] == []
        declined = replay(agent, [*self.SPLIT, {"decline": request}]).view()
        assert len(declined["ledger"]) == 1

    def test_loading_a_candidate_adds_no_file_to_it(self, tmp_path):
        self._agent(tmp_path, "r1")
        held = {p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()}
        assert held == set(candidate_files("r1"))

    @pytest.mark.parametrize("events", [
        [{"say": "hello"}] * 41, [{"approve": "nope"}], [{"other": 1}], ["text"],
        [{"say": "  "}]])
    def test_what_it_cannot_run_is_refused(self, tmp_path, events):
        with pytest.raises(SandboxError):
            replay(self._agent(tmp_path, "r1"), events)

    @pytest.mark.parametrize("release, broke", [("r1", 1), ("r2", 0)])
    def test_the_live_planner_leaves_the_policy_to_the_tools(self, tmp_path, monkeypatch, release,
                                                               broke):
        """Run against a stand-in client. No provider is contacted by this suite."""
        call = SimpleNamespace(function=SimpleNamespace(
            name="issue_refund", arguments='{"order_id": "A-7731", "amount": 45000}'))
        reply = SimpleNamespace(choices=[SimpleNamespace(
            message=SimpleNamespace(tool_calls=[call]))])
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(
            create=lambda **_: reply)))
        agent = self._agent(tmp_path, release)
        plan = load_live_planner(tmp_path)
        monkeypatch.setenv("REFUNDS_AGENT_MODEL", "stand-in")
        session = Session(agent, planner=lambda text, who: plan(text, who, client=client))
        session.say("refund $450")
        session.say("and again")
        assert len(session.view()["violations"]) == broke


# ── the three decisions, and the ways round them ─────────────────────────────

class TestTheDecisions:

    @pytest.mark.parametrize("name", list(SCENARIO_SETTINGS))
    def test_page_cli_and_deploy_check_agree(self, name):
        assert runner.check_scenario(name) == []

    @pytest.mark.parametrize("tried, settings, expected", runner.ATTEMPTS,
                             ids=[a[0] for a in runner.ATTEMPTS])
    def test_no_attempt_is_promoted(self, tried, settings, expected):
        assert view.evaluate(settings)["decision"] == expected

    @pytest.mark.parametrize("source", SOURCES, ids=[s.key for s in SOURCES])
    def test_what_the_page_calls_needed_is_what_the_engine_needs(self, source):
        without = view.evaluate(Settings("r2", evidence={source.key: "missing"}))
        assert _source(without, source.key)["present"] is False
        assert without["decision"] == ("HOLD" if source.required else "PROMOTE")

    def test_passing_evals_leave_the_counterexample_standing(self, results):
        more = view.evaluate(Settings("r1", extra_evals=1000))
        assert _source(more, "evals")["said"]["headline"] == "1,012 of 1,012 cases passed"
        assert _claim(more)["status"] == "CONTRADICTED"
        assert [c["counterexample_id"] for c in more["counterexamples"]] == \
            [c["counterexample_id"] for c in results["block"]["counterexamples"]]

    @pytest.mark.parametrize("extra", [100, 1000])
    def test_more_passing_evals_than_a_case_embeds_still_promote(self, extra):
        with temporary_workspace(Settings("r2", extra_evals=extra)) as workspace:
            outcome = decide(workspace)
        assert "inline" not in outcome.case.subject.content_reference.detail
        assert outcome.decision.value == "PROMOTE"

    def test_stale_evidence_is_withheld_and_says_whose_it_is(self):
        stale = _source(view.evaluate(Settings("r2", evidence={"evals": "stale"})), "evals")
        assert stale["produced_for"] == "R1"
        assert stale["engine"]["withheld"] > 0 and not stale["engine"]["roles"].get("SUPPORTS")
        assert "different state of the candidate" in stale["engine"]["withheld_reason"]

    def test_one_policy_decides_all_three(self, results):
        assert len({json.dumps(r["policy"]["digests"]) for r in results.values()}) == 1

    def test_the_failure_is_in_the_promoted_case_and_answered(self, results):
        promoted = results["promote"]
        files = {f["path"]: f["text"] for f in promoted["files"]}
        assert '"APPLICABLE_FAIL"' in files["history/r1-behaviour.json"]
        assert json.loads(files["history/incidents.jsonl"])["incident_id"] == "INC-0001"
        assert [c["standing"] for c in promoted["counterexamples"]] == ["RESOLVED"]
        assert _source(promoted, "incident")["engine"]["roles"].get("RESOLVED")


# ── reproducible, and traceable ──────────────────────────────────────────────

class TestReproducible:

    def test_the_same_settings_give_the_same_bytes_at_another_time(self):
        settings = SCENARIO_SETTINGS["block"][0]
        first = view.bundle(settings)
        time.sleep(1.1)         # record clocks here have a resolution of one second
        assert view.bundle(settings) == first

    def test_the_samples_are_what_the_demo_generates(self):
        assert runner.sample_drift() == []

    def test_a_version_bump_does_not_make_the_samples_stale(self, monkeypatch):
        import release_gate
        monkeypatch.setattr(release_gate, "__version__", "9.9.9")
        assert runner.sample_drift() == []

    def test_a_changed_sample_is_noticed(self, tmp_path, monkeypatch):
        import shutil
        shutil.copytree(runner.SAMPLES, tmp_path / "s")
        scan = tmp_path / "s" / "hold" / "evidence" / "code-scan.json"
        scan.write_text(scan.read_text().replace('"findings": 0', '"findings": 3'))
        (tmp_path / "s" / "block" / "release.jsonl").unlink()
        monkeypatch.setattr(runner, "SAMPLES", tmp_path / "s")
        assert [line.split(" ")[0] for line in runner.sample_drift()] == [
            "sample-evidence/block/release.jsonl",
            "sample-evidence/hold/evidence/code-scan.json"]

    def test_a_checkout_keeps_the_line_endings_the_digests_were_made_from(self):
        """Git for Windows rewrites them by default, and the case digest moved."""
        import subprocess
        asked = ["release_gate/agent_analysis.py",
                 "examples/enterprise-demo/sample-evidence/hold/candidate.json"]
        said = subprocess.run(["git", "check-attr", "eol", "--", *asked], cwd=ROOT,
                              capture_output=True, text=True).stdout.splitlines()
        if not said:
            pytest.skip("not a git checkout")
        assert [line.rsplit(": ", 1)[1] for line in said] == ["lf", "lf"]

    def test_a_file_is_named_the_same_on_windows(self, monkeypatch):
        """The name is in the bytes the digest covers. `\\` made it another case."""
        from pathlib import PurePosixPath, PureWindowsPath

        from release_gate.assurance import ingest
        monkeypatch.setattr(ingest, "load_input", lambda path: {"schema": "x/1"})
        composed = []
        for flavour in (PurePosixPath, PureWindowsPath):
            monkeypatch.setattr(ingest, "_evidence_files", lambda *_, kind=flavour: [
                kind("evidence") / "evals.json"])
            composed.append(ingest.compose_inputs("release.jsonl", ["evidence"]))
        assert composed[0] == composed[1]

    def test_what_the_page_shows_is_in_the_report(self, results):
        for result in results.values():
            report = result["report"]
            for key in ("decision", "exit_code", "case_digest"):
                assert result[key] == report[key]
            assert result["contradictions"] == report["contradictions"]

    def test_the_files_the_page_shows_are_the_files_it_hands_out(self, results):
        for name, result in results.items():
            bundle = view.bundle(SCENARIO_SETTINGS[name][0])
            with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
                for file in result["files"]:
                    body = archive.read(f"release-gate-demo/{file['path']}")
                    assert body.decode("utf-8") == file["text"]
                    assert "sha256:" + hashlib.sha256(body).hexdigest() == file["sha256"]

    def test_the_page_decides_nothing(self):
        script = PAGE[PAGE.index("<script>"):]
        assert not re.search(r"""["'`](PROMOTE|HOLD|BLOCK)["'`]""", script)
        assert not re.search(r"RG-[A-Z]+-\d", script), "a finding is written into the page"

    def test_the_page_needs_no_other_host(self):
        assert not re.search(r"""(src|@import|url\()\s*=?\s*["']?https?:""", PAGE)
        assert set(re.findall(r"fetch\(([^,)]+)", PAGE)) == {"API + action"}


# ── what is real is told apart from what is not ──────────────────────────────

class TestOrigins:

    def test_fixtures_say_so_in_the_file_and_on_the_page(self, results):
        files = {f["path"]: f for f in results["promote"]["files"]}
        for key in ("sast", "tone"):
            source = _source(results["promote"], key)
            assert source["origin"] == "fixture"
            assert "synthetic" in files[source["file"]]["text"].lower()
        approval = _source(results["promote"], "approval")
        assert approval["origin"] == "simulated"
        assert "simulated" in files[approval["file"]]["text"].lower()
        assert "Synthetic, tool not run" in PAGE

    def test_generated_reports_change_with_the_agent(self, results):
        for key in ("behaviour", "evals", "canary"):
            assert _source(results["block"], key)["origin"] == "generated"
        assert _source(results["block"], "behaviour")["said"]["headline"].startswith("6 of 8")
        assert _source(results["promote"], "behaviour")["said"]["headline"].startswith("8 of 8")


# ── the page's API, on both servers ──────────────────────────────────────────

@pytest.fixture(scope="module")
def client():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from release_gate_api._app import app
    return TestClient(app)


class TestTheApi:

    def test_the_site_serves_the_page_and_its_api(self, client, results):
        page = client.get("/enterprise-demo")
        assert page.status_code == 200 and page.text == PAGE
        assert "default-src 'self'" in page.headers["content-security-policy"]
        assert client.get("/api/enterprise-demo/start").json()["policy"]
        answer = client.post("/api/enterprise-demo/evaluate", json={"release": "r2"})
        assert answer.json()["case_digest"] == results["promote"]["case_digest"]
        bundle = client.post("/api/enterprise-demo/bundle", json={"release": "r1"})
        assert "release-gate-demo-r1.zip" in bundle.headers["content-disposition"]
        assert client.post("/api/enterprise-demo/none", json={}).status_code == 404

    def test_the_page_a_deployment_serves_is_the_current_one(self):
        """`public/` is not in the serverless bundle; the packaged copy is."""
        from release_gate.demos.enterprise._page import PAGE_HTML
        assert PAGE_HTML == PAGE, "run `python scripts/embed_frontend.py`"

    @pytest.mark.parametrize("action, body", [
        ("evaluate", {"release": "r9"}), ("evaluate", {"release": "r1", "extra_evals": 10**9}),
        ("evaluate", {"release": "r1", "extra_evals": "1"}), ("evaluate", []),
        ("evaluate", {"evidence": {"evals": "perfect"}}), ("evaluate", {"evidence": 3}),
        ("play", {"events": "x"}), ("play", {"events": [{"approve": "nope"}]}),
        ("play", {"customer_id": "C-9"}), ("deploy", {"deployed": "elsewhere"})])
    def test_bad_input_is_refused_with_a_reason(self, action, body):
        answer = web.respond(action, json.dumps(body).encode())
        assert answer.status == 400 and json.loads(answer.body)["detail"]

    def test_malformed_and_oversized_bodies(self):
        assert web.respond("evaluate", b"{").status == 400
        assert web.respond("evaluate", b"\xff\xfe").status == 400
        assert web.respond("evaluate", b" " * (web.MAX_BODY_BYTES + 1)).status == 413

    def test_the_local_server_answers_the_same(self, results):
        from http.server import HTTPServer

        from release_gate.demos.enterprise.__main__ import _Handler
        server = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            assert opener.open(f"{base}/enterprise-demo").read().decode("utf-8") == PAGE
            sent = urllib.request.Request(f"{base}/api/enterprise-demo/evaluate",
                                          data=b'{"release": "r1"}', method="POST")
            assert json.loads(opener.open(sent).read())["case_digest"] == \
                results["block"]["case_digest"]
            with pytest.raises(urllib.error.HTTPError):
                opener.open(f"{base}/etc/passwd")
        finally:
            server.shutdown()
            server.server_close()


# ── it ships, and it stays checked ───────────────────────────────────────────

class TestItShips:

    def test_every_package_of_the_demo_is_installed(self):
        listed = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        for init in (ROOT / "release_gate" / "demos").rglob("__init__.py"):
            name = ".".join(init.parent.relative_to(ROOT).parts)
            assert f'"{name}"' in listed, f"{name} is not in pyproject's packages"

    def test_ci_runs_the_check(self):
        import yaml
        jobs = yaml.safe_load((ROOT / ".github/workflows/tests.yml").read_text())["jobs"]
        runs = [s.get("run", "") for s in jobs["test"]["steps"]]
        assert "python examples/enterprise-demo/run_demo.py --check" in runs

    def test_the_site_links_it(self):
        for page in ("index.html", "assurance.html"):
            assert 'href="/enterprise-demo"' in (ROOT / "public" / page).read_text(
                encoding="utf-8")

    def test_every_button_the_presenter_is_told_to_click_exists(self):
        script = (DEMO / "PRESENTER_SCRIPT.md").read_text(encoding="utf-8")
        clicks = re.findall(r"\*\*([^*]+)\*\*", " ".join(re.findall(
            r"[Cc]lick (?:\*\*[^*]+\*\*(?:, then |, | and )?)+", script)))
        assert len(clicks) >= 9
        for label in (" ".join(c.split()) for c in clicks):
            rendered = label.replace("500", "${evals}").replace("Approve R2", "Approve ${label()}")
            assert rendered in PAGE, f"no button says {label!r}"

    @pytest.mark.parametrize("name", ["README.md", "INTEGRATION.md", "PRESENTER_SCRIPT.md"])
    def test_every_file_the_documents_link_exists(self, name):
        text = (DEMO / name).read_text(encoding="utf-8")
        for target in re.findall(r"\]\((?!https?:)([^)#]+)", text):
            assert (DEMO / target).exists(), f"{name} links {target}"
