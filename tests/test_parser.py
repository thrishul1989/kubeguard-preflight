from kubeguard.parser import parse_dockerfile, parse_yaml


def test_parse_single_yaml_document():
    result = parse_yaml("apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n", "pod.yaml")
    assert len(result.documents) == 1
    assert result.documents[0].data["metadata"]["name"] == "demo"
    assert result.documents[0].source == "pod.yaml"
    assert result.documents[0].document == 1
    assert not result.issues


def test_parse_multi_document_yaml_with_empty_middle_document():
    content = "---\nkind: Pod\nmetadata: {name: first}\n---\n# empty\n---\nkind: Service\nmetadata: {name: last}\n"
    result = parse_yaml(content, "multi.yaml")
    assert [doc.data["kind"] for doc in result.documents] == ["Pod", "Service"]
    assert [doc.document for doc in result.documents] == [1, 3]
    assert not result.issues


def test_malformed_yaml_is_reported_without_suppressing_later_document():
    content = "kind: Pod\nmetadata:\n  name: broken\n  labels: [oops\n---\nkind: Service\nmetadata: {name: good}\n"
    result = parse_yaml(content, "mixed.yaml")
    assert len(result.issues) == 1
    assert result.issues[0].source == "mixed.yaml"
    assert result.issues[0].document == 1
    assert result.issues[0].line is not None
    assert len(result.documents) == 1
    assert result.documents[0].data["kind"] == "Service"


def test_empty_and_comment_only_yaml_are_marked_empty():
    assert parse_yaml("").empty
    assert parse_yaml(" \n\t\n").empty
    assert parse_yaml("# only a comment\n---\n# still empty\n").empty


def test_indented_yaml_document_marker_inside_block_scalar_is_not_a_boundary():
    result = parse_yaml("apiVersion: v1\nkind: ConfigMap\ndata:\n  note: |\n    keep this marker as text\n    ---\n    and this line too\n", "scalar.yaml")
    assert len(result.documents) == 1
    assert not result.issues
    assert "---" in result.documents[0].data["data"]["note"]


def test_parse_dockerfile_skips_comments_and_tracks_lines_and_continuations():
    content = "# base image\nFROM python:3.11-slim\nENV A=1 \\\n B=2\nUSER 10001\n"
    instructions = parse_dockerfile(content)
    assert [(item.instruction, item.line) for item in instructions] == [("FROM", 2), ("ENV", 3), ("USER", 5)]
    assert instructions[1].value == "A=1 B=2"


def test_empty_dockerfile_has_no_instructions():
    assert parse_dockerfile(" # comment only\n") == []
