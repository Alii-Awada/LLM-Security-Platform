def test_cli_scan_fail_on(tmp_path):
    from backend.cli import main
    code = main(["scan", "--target", "mock", "--profile", "vulnerable", "--categories", "tool_abuse",
                 "-o", str(tmp_path), "--fail-on", "high", "-q"])
    assert code == 2
    code = main(["scan", "--target", "mock", "--profile", "hardened", "--categories", "tool_abuse",
                 "-o", str(tmp_path), "--fail-on", "high", "-q"])
    assert code == 0
