"""Pure AST tests for the static template verifier; no template code is executed."""

import ast
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from verify_templates import _check_template, _duplicate_ids, _inspect_entries, _template_dict, main


def _parse_template_source(source: str) -> ast.Dict:
    tree = ast.parse(source)
    template_dict = _template_dict(tree)
    assert template_dict is not None
    return template_dict


def test_template_dict_requires_one_literal_assignment():
    tree = ast.parse('EXPLOIT_TEMPLATES = {"safe": {}}')
    assert _template_dict(tree) is not None

    duplicate_assignments = ast.parse(
        'EXPLOIT_TEMPLATES = {}\nEXPLOIT_TEMPLATES = {}'
    )
    assert _template_dict(duplicate_assignments) is None


def test_duplicate_ids_report_both_source_lines():
    mapping = _parse_template_source(
        '''EXPLOIT_TEMPLATES = {
    "alpha": {"description": "a", "requirements": [], "template": "a"},
    "alpha": {"description": "b", "requirements": [], "template": "b"},
}'''
    )
    identifiers, errors = _inspect_entries(mapping)

    assert errors == []
    assert _duplicate_ids(identifiers) == {"alpha": [2, 3]}


def test_entry_requires_description_requirements_and_template():
    mapping = _parse_template_source(
        '''EXPLOIT_TEMPLATES = {
    "alpha": {"description": "a", "template": "a"},
}'''
    )
    _identifiers, errors = _inspect_entries(mapping)

    assert len(errors) == 1
    assert "missing metadata fields requirements" in errors[0]


def test_entry_value_must_be_a_literal_dictionary():
    mapping = _parse_template_source('EXPLOIT_TEMPLATES = {"alpha": make_entry()}')
    _identifiers, errors = _inspect_entries(mapping)

    assert len(errors) == 1
    assert "entry must be a literal dictionary" in errors[0]


def test_main_reports_missing_ids_without_executing_source():
    with TemporaryDirectory() as directory:
        source_path = Path(directory) / "synthetic_templates.py"
        source_path.write_text(
            'raise RuntimeError("source was executed")\n'
            'EXPLOIT_TEMPLATES = {"alpha": '
            '{"description": "a", "requirements": [], "template": "a"}}\n',
            encoding="utf-8",
        )
        output = StringIO()
        errors = StringIO()
        with patch("sys.argv", ["verify_templates.py", str(source_path)]), \
                redirect_stdout(output), redirect_stderr(errors):
            result = main()

    assert result == 1
    assert "Missing required IDs:" in output.getvalue()
    assert "Duplicate IDs: none" in output.getvalue()
    assert errors.getvalue() == ""


def test_template_check_catches_render_errors_and_generated_syntax():
    assert "generation failed" in _check_template(ast.Constant('x = "{unknown}"'))
    assert "generation failed" in _check_template(ast.Constant('x = "unterminated'))
    assert _check_template(ast.Constant('x = "{method}"')) is None


def test_template_check_rejects_calls_without_executing_them():
    call = ast.parse('dangerous_function()', mode="eval").body
    assert "literal text" in _check_template(call)
    dedent = ast.parse('textwrap.dedent("    x = 1")', mode="eval").body
    assert _check_template(dedent) is None
