from infragraph_slicer.refs import extract_refs, extract_refs_with_meta


def test_index_brackets_and_trailing_attrs_trimmed():
    assert extract_refs("${aws_subnet.a[0].id}") == ["aws_subnet.a"]


def test_multiple_template_references():
    assert set(extract_refs("${var.x}-${local.y}")) == {"var.x", "local.y"}


def test_each_value_ignored():
    assert extract_refs("${each.value}") == []


def test_nested_list_and_dict_expressions():
    expr = [
        "${var.a}",
        {
            "k": "${aws_vpc.main.id}",
            "nested": ["${data.aws_ami.ubuntu.id}"],
        },
    ]
    assert set(extract_refs(expr)) == {
        "var.a",
        "aws_vpc.main",
        "data.aws_ami.ubuntu",
    }


def test_module_output_ref():
    assert extract_refs("${module.network.vpc_id}") == ["module.network.vpc_id"]


def test_data_source_ref():
    assert extract_refs("${data.aws_iam_policy_document.x.json}") == [
        "data.aws_iam_policy_document.x"
    ]


def test_dynamic_flag_set_for_each():
    meta = extract_refs_with_meta("${each.value}")
    assert meta.refs == []
    assert meta.dynamic is True
    assert extract_refs_with_meta("${var.x}").dynamic is False


def test_function_names_ignored():
    assert extract_refs("${jsonencode({a = var.x})}") == ["var.x"]
