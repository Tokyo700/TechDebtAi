import pytest
from pydantic import ValidationError

from techdebt_ai.schemas import Assessment, Claim, Flag, TechInput, parse_iso_date


@pytest.mark.parametrize(
    "line,name,version",
    [
        ("django 4.2", "django", "4.2"),
        ("react 17", "react", "17"),
        ("log4j 2.14", "log4j", "2.14"),
        ("python==3.8", "python", "3.8"),
        ("react@17.0.2", "react", "17.0.2"),
        ("spring boot 2.7", "spring boot", "2.7"),
        ("kubernetes", "kubernetes", None),
        ("node v18", "node", "18"),
    ],
)
def test_parse(line, name, version):
    t = TechInput.parse(line)
    assert (t.name, t.version) == (name, version)


def test_parse_many_skips_comments_blanks_and_dupes():
    techs = TechInput.parse_many("django 4.2\n# comment\n\nreact 17, Django 5.0")
    assert [t.label for t in techs] == ["django 4.2", "react 17"]
    assert techs[0].key == "django"
    assert TechInput.parse("Spring Boot 2.7").key == "spring-boot"


def test_claim_requires_source_unless_insufficient():
    assert not Claim().known
    assert Claim(value="5.1", source_url="https://x").known
    with pytest.raises(ValidationError):
        Claim(value="5.1")


def test_assessment_normalises_flag_and_action():
    a = Assessment(tech_key="x", name="x", flag="red", suggested_action="UPGRADE")
    assert a.flag is Flag.RED
    assert a.suggested_action.value == "upgrade"


def test_parse_iso_date():
    assert str(parse_iso_date("2024-04-30")) == "2024-04-30"
    assert str(parse_iso_date("released 2023-10-02T00:00Z")) == "2023-10-02"
    assert str(parse_iso_date("2025-10")) == "2025-10-01"
    assert parse_iso_date("soon") is None


def test_sample_file_parses_to_six():
    from pathlib import Path
    techs = TechInput.parse_many((Path(__file__).parent.parent / "sample_techs.txt").read_text())
    assert [t.label for t in techs] == ["django 5.2", "postgresql 17", "react 17", "spring boot 3.3", "python 3.8", "log4j 2.14"]


def test_commas_in_comments_ignored():
    assert TechInput.parse_many("# a, b, c\nreact 17 # x, y") == [TechInput(name="react", version="17")]
