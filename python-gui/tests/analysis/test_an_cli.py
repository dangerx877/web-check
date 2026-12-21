import argparse

from webcheck_pro.analysis import Record, cli


def _args(configure, argv):
    ap = argparse.ArgumentParser()
    configure(ap)
    return ap.parse_args(argv)


def test_cli_commands(an_sqlite, capsys):
    p, svc = an_sqlite
    svc.ingest([Record("organisation", "a", "Clitest Ltd", {"name": "Clitest Ltd", "lei": "TESTLEI0000000000077",
                                                           "city": "Leeds"}, source="gleif"),
                Record("organisation", "b", "Clitest Limited", {"name": "Clitest Limited", "lei": "TESTLEI0000000000077",
                                                               "city": "York"}, source="opencorporates"),
                Record("organisation", "c", "Clitest Lt", {"name": "Clitest Lt"}, source="wikidata")])
    assert cli.run_search(p, _args(cli.configure_search, ["clitest"])) == 0
    assert "3 result(s)" in capsys.readouterr().out
    assert cli.run_search(p, _args(cli.configure_search, ["clitest ("])) == 2
    assert "query error" in capsys.readouterr().out
    assert cli.run_search(p, _args(cli.configure_search, ["--parse", "a OR b"])) == 0
    assert cli.run_review(p, _args(cli.configure_review, ["run"])) == 0
    assert '"auto_linked": 1' in capsys.readouterr().out
    assert cli.run_review(p, _args(cli.configure_review, ["list"])) == 0
    out = capsys.readouterr().out
    cid = int(out.split()[0].lstrip("#"))
    assert cli.run_review(p, _args(cli.configure_review, ["reject", str(cid), "--note", "no"])) == 0
    assert cli.run_conflicts(p, _args(cli.configure_conflicts, ["list"])) == 0
    out = capsys.readouterr().out
    assert "city" in out
    conf_id = int(out.split("\n")[-2].split()[0].lstrip("#"))
    assert cli.run_conflicts(p, _args(cli.configure_conflicts, ["resolve", str(conf_id), "pick", "--value", "Leeds"])) == 0
    assert '"resolved"' in capsys.readouterr().out
