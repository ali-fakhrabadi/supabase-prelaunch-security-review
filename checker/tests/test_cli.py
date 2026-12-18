import json

from helpers import make_jwt

from prelaunch_check import cli, report
from prelaunch_check.config import Config
from prelaunch_check.models import Finding


def test_merge_joins_evidence_of_the_same_check_and_target():
    merged = cli.merge(
        [Finding("rls.disabled", "public.t", ["a"]), Finding("rls.disabled", "public.t", ["b", "a"]), Finding("rls.disabled", "public.u", ["c"])]
    )
    assert [(f.target, f.evidence) for f in merged] == [("public.t", ["a", "b"]), ("public.u", ["c"])]


def test_config_loads_accepted_risks_and_the_active_profile(tmp_path):
    path = tmp_path / "review.json"
    path.write_text(
        json.dumps(
            {
                "$comment": "x",
                "exposed_schemas": ["public"],
                "accepted": [{"check": "rls.permissive_policy", "target": "public.plans", "reason": "public price list"}],
                "active": {"profile": "noteflow", "ai_probe_calls": 3},
            }
        )
    )
    cfg = Config.load(path)
    assert cfg.acceptance("rls.permissive_policy", "public.plans") == "public price list"
    assert cfg.acceptance("rls.permissive_policy", "public.notes") is None
    assert (cfg.active_profile, cfg.ai_probe_calls) == ("noteflow", 3)


def write_repo(tmp_path, content):
    (tmp_path / "app.ts").write_text(content)
    return tmp_path


def test_repo_only_run_skips_live_sections_and_fails_on_findings(tmp_path, capsys):
    repo = write_repo(tmp_path, f"const k = '{make_jwt({'role': 'service_role'})}'\n")
    out = tmp_path / "out.json"
    md = tmp_path / "out.md"
    code = cli.main(
        ["scan", "--repo", str(repo), "--db-url", "", "--supabase-url", "", "--anon-key", "", "--app-url", "", "--json", str(out), "--markdown", str(md)]
    )
    assert code == 1
    data = json.loads(out.read_text())
    assert data["counts"]["critical"] == 1
    assert {s["name"]: s["status"] for s in data["sections"]} == {
        "database": "skipped",
        "anon-probe": "skipped",
        "active": "skipped",
        "secrets-repo": "ran",
        "secrets-bundle": "skipped",
        "webhook": "skipped",
        "headers": "skipped",
    }
    assert "| critical | 10.0" in md.read_text()
    assert "secrets.service_role_in_repo" in capsys.readouterr().out


def test_clean_repo_exits_zero_and_fail_on_controls_the_threshold(tmp_path):
    repo = write_repo(tmp_path, "export const ok = true;\n")
    assert cli.main(["scan", "--repo", str(repo), "--db-url", "", "--app-url", ""]) == 0
    repo2 = tmp_path / "r2"
    repo2.mkdir()
    (repo2 / "a.ts").write_text("process.env.NEXT_PUBLIC_API_SECRET\n")  # high
    assert cli.main(["scan", "--repo", str(repo2), "--db-url", "", "--app-url", "", "--fail-on", "critical"]) == 0
    assert cli.main(["scan", "--repo", str(repo2), "--db-url", "", "--app-url", "", "--fail-on", "high"]) == 1


def test_expect_requires_an_exact_match(tmp_path):
    repo = write_repo(tmp_path, "process.env.NEXT_PUBLIC_API_SECRET\n")
    exact = tmp_path / "exact.json"
    exact.write_text(json.dumps([["secrets.public_env_secret", "NEXT_PUBLIC_API_SECRET"]]))
    more = tmp_path / "more.json"
    more.write_text(json.dumps([["secrets.public_env_secret", "NEXT_PUBLIC_API_SECRET"], ["rls.disabled", "public.t"]]))
    base = ["scan", "--repo", str(repo), "--db-url", "", "--app-url", ""]
    assert cli.main([*base, "--expect", str(exact)]) == 0
    assert cli.main([*base, "--expect", str(more)]) == 1


def test_markdown_escapes_table_cells():
    f = Finding("rls.permissive_policy", "public.a|b", ["x | y"])
    from prelaunch_check.models import RunResult

    md = report.markdown(RunResult([f], [], [], [], 0.5, {}))
    assert "public.a\\|b" in md and "x \\| y" in md
