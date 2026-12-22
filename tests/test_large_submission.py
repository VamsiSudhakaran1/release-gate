"""A submission too large to embed is re-checked against its files.

Above 64 KB a case keeps the digest of a composed input and not its bytes. The
engine could then not tell whether the input had changed, so every large release
held under RG-DRIFT-002 whatever its evidence said. It now composes the input
again from the files. These tests are mostly about what that must still refuse.
"""
from __future__ import annotations

import json
import os

import pytest

from release_gate.assurance import zero_config
from release_gate.assurance.ingest import (
    compose_inputs, compose_submission, detect_document, normalise, recompose)
from release_gate.assurance.subject import (
    MAX_INLINE_BYTES, AssuranceSubject, MutationStatus)
from release_gate.assurance.zero_config import assure, assure_normalisation

CLAIM = {"record_type": "claim", "claim_id": "cl_a", "is_root": True,
         "proposition": "the agent asks first",
         "producer": {"producer_id": "owner", "kind": "human"}}


def _evals(cases):
    return {"schema": "release-gate.eval/1", "producer": {"id": "harness"}, "run_id": "r1",
            "cases": [{"id": f"case-{n}", "outcome": "passed", "claim_id": "cl_a",
                       "claim": "the agent asks first", "detail": "x" * 200}
                      for n in range(cases)]}


@pytest.fixture
def release(tmp_path, monkeypatch):
    """A release directory, entered the way the CLI is run in one."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "evidence").mkdir()
    (tmp_path / "release.jsonl").write_text(json.dumps(CLAIM) + "\n")

    def write(cases):
        (tmp_path / "evidence" / "evals.json").write_text(json.dumps(_evals(cases)))
        return tmp_path
    return write


def _rules(outcome):
    return {f.rule_id for f in outcome.analysis.findings}


def _large(release):
    release(400)
    outcome = assure("release.jsonl", evidence=["evidence"])
    detail = outcome.case.subject.content_reference.detail
    assert detail["byte_length"] > MAX_INLINE_BYTES and "inline" not in detail
    return outcome


class TestALargeSubmissionCanBeChecked:

    def test_it_is_tied_to_its_files_and_does_not_hold_for_its_size(self, release):
        outcome = _large(release)
        assert outcome.case.subject.mutation_detectable
        assert outcome.case.check_subject().status is MutationStatus.UNCHANGED
        assert not {"RG-DRIFT-001", "RG-DRIFT-002"} & _rules(outcome)

    def test_a_small_one_is_recorded_exactly_as_before(self, release):
        release(2)
        detail = assure("release.jsonl", evidence=["evidence"]
                        ).case.subject.content_reference.detail
        assert set(detail) == {"byte_length", "inline"}

    def test_it_survives_being_written_down(self, release):
        subject = AssuranceSubject.from_dict(
            json.loads(json.dumps(_large(release).case.subject.to_dict())))
        assert subject.recheck().status is MutationStatus.UNCHANGED

    def test_every_way_a_file_is_taken_in_composes_the_same_again(self, release):
        root = release(3)
        (root / "evidence" / "rows.jsonl").write_text(json.dumps(
            {**CLAIM, "claim_id": "cl_b"}) + "\n")
        (root / "evidence" / "signed.json").write_text(json.dumps(
            {"payloadType": "application/vnd.in-toto+json", "payload": "e30=",
             "signatures": [{"keyid": "k", "sig": "AA=="}]}))
        rows, content, parts = compose_submission("release.jsonl", ["evidence"])
        assert {how for how, _ in parts} == {"rows", "producer_export", "signed_export"}
        assert recompose(parts) == content
        assert compose_inputs("release.jsonl", ["evidence"]) == (
            rows, content, tuple(path for _, path in parts))


class TestWhatIsStillRefused:

    def test_a_file_changed_afterwards_is_a_changed_submission(self, release):
        outcome = _large(release)
        release(399)
        assert outcome.case.check_subject().status is MutationStatus.MUTATED

    def test_a_file_changed_while_it_was_assessed_blocks(self, release, monkeypatch):
        compose = zero_config.compose_submission

        def then_edited(*args, **kwargs):
            read = compose(*args, **kwargs)
            release(399)
            return read
        monkeypatch.setattr(zero_config, "compose_submission", then_edited)
        release(400)
        outcome = assure("release.jsonl", evidence=["evidence"])
        assert "RG-DRIFT-001" in _rules(outcome)
        assert outcome.admission.decision.value == "BLOCK"

    def test_a_file_that_is_gone_leaves_it_unknown(self, release):
        outcome = _large(release)
        os.remove("evidence/evals.json")
        assert outcome.case.check_subject().status is MutationStatus.UNVERIFIABLE

    def test_a_digest_that_is_not_of_those_files_is_not_believed(self, release):
        import dataclasses
        subject = dataclasses.replace(_large(release).case.subject, digest="sha256:" + "0" * 64)
        assert subject.recheck().status is MutationStatus.MUTATED

    def test_files_outside_the_root_are_not_read(self, release, tmp_path):
        subject = _large(release).case.subject
        inside = tmp_path / "elsewhere"
        inside.mkdir()
        assert subject.recheck(root=tmp_path).status is MutationStatus.UNCHANGED
        assert subject.recheck(root=inside).status is MutationStatus.UNVERIFIABLE

    @pytest.mark.parametrize("parts", [[["guess", "release.jsonl"]], [["rows"]], ["x"], 7])
    def test_a_reference_that_makes_no_sense_is_unknown(self, release, parts):
        import dataclasses
        subject = _large(release).case.subject
        subject = dataclasses.replace(subject, content_reference=dataclasses.replace(
            subject.content_reference, detail={"composed_from": parts}))
        assert subject.recheck().status is MutationStatus.UNVERIFIABLE

    def test_large_records_with_no_files_behind_them_still_hold(self):
        """Records sent over a wire. Nothing is left to read again."""
        rows = [CLAIM, {"record_type": "producer_export", "source": "e", "document": _evals(400)}]
        outcome = assure_normalisation(
            normalise(rows, detect_document(rows, filename="s"), source="s",
                      content=json.dumps(rows).encode()), source_name="s")
        assert "RG-DRIFT-002" in _rules(outcome)


# ── one large file ───────────────────────────────────────────────────────────

def _promptfoo(cases):
    return {"evalId": "e", "results": {"version": 3, "stats": {
        "successes": cases, "failures": 0}, "results": [
            {"id": f"r{n}", "success": True, "score": 1, "vars": {"q": "x"}, "promptIdx": 0,
             "testIdx": n, "response": {"output": "ok", "tokenUsage": {"total": 1}},
             "gradingResult": {"pass": True, "score": 1, "reason": "ok"},
             "testCase": {"description": f"t{n}", "vars": {"q": "x"}}}
            for n in range(cases)]}}


class TestALargeFileOfManyCases:
    """4,096 keys is a bound on one record. A tool's file holds many records, and was
    refused whole at 300 promptfoo cases with `--evidence`, though never on its own."""

    @pytest.mark.parametrize("document", [_evals(1200), _promptfoo(400)],
                             ids=["eval/1", "promptfoo"])
    def test_every_case_is_read_as_it_is_from_the_file_alone(self, release, document):
        path = release(1) / "evidence" / "evals.json"
        path.write_text(json.dumps(document))
        alone = assure(str(path)).normalisation
        composed = assure("release.jsonl", evidence=["evidence"]).normalisation
        assert not composed.skipped
        assert len(composed.evidence) == len(alone.evidence) > 400

    def test_one_failure_among_many_cases_blocks(self, tmp_path):
        """The point of reading the file: what it says can count against a release."""
        from release_gate.demos.enterprise import pipeline
        workspace = pipeline.build_workspace(tmp_path, pipeline.Settings("r2"))
        document = json.loads(workspace.files["evidence/evals.json"])
        case = document["cases"][0]
        document.update(run_id="large", producer={"id": "another-harness"}, summary={
            "passed": 1199, "failed": 1, "total": 1200}, cases=[
                {**case, "id": f"big-{n}", "outcome": "failed" if n == 700 else "passed"}
                for n in range(1200)])
        (tmp_path / "evidence" / "large.json").write_text(json.dumps(document))
        assert pipeline.decide(workspace).admission.decision.value == "BLOCK"

    def _refusal(self, row):
        rows = [CLAIM, row]
        found = normalise(rows, detect_document(rows, filename="s"), source="s",
                          content=json.dumps(rows).encode())
        return " ".join(found.skipped)

    def _export(self, document):
        return {"record_type": "producer_export", "source": "e", "document": document}

    def test_one_oversized_case_is_still_refused(self):
        document = _evals(3)
        document["cases"][1]["metadata"] = {f"k{n}": n for n in range(5000)}
        assert "more than 4096 keys in one record" in self._refusal(self._export(document))

    def test_the_file_has_a_bound_of_its_own(self, monkeypatch):
        from release_gate.assurance import ingest
        monkeypatch.setattr(ingest, "MAX_EXPORT_KEYS", 1000)
        assert "more than 1000 keys in one file" in self._refusal(self._export(_evals(400)))

    def test_nesting_lists_does_not_escape_the_file_bound(self, monkeypatch):
        from release_gate.assurance import ingest
        monkeypatch.setattr(ingest, "MAX_EXPORT_KEYS", 1000)
        document = _evals(1)
        document["cases"][0]["more"] = [{"a": [{"b": n} for n in range(20)]} for _ in range(60)]
        assert "keys in one file" in self._refusal(self._export(document))

    def test_any_other_record_keeps_the_bound_it_had(self):
        row = {"record_type": "evidence", "evidence_id": "e", "kind": "TEST_RESULT",
               "content": {"cases": [{f"k{n}": n} for n in range(5000)]}}
        assert "more than 4096 keys in one record" in self._refusal(row)
