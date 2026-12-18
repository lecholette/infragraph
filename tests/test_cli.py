

def test_a_file_that_is_not_a_database_is_a_clean_error(tmp_path, capsys):
    from infragraph_slicer.cli import main

    junk = tmp_path / "junk.db"
    junk.write_text("not sqlite\n")
    for argv in (["query", "--db", str(junk), "--count"], ["wa", "audit", "--db", str(junk), "--offline", "--no-docs"]):
        assert main(argv) == 2
        err = capsys.readouterr().err
        assert "cannot read" in err and "Traceback" not in err
