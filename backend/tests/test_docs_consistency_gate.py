"""The documentation gate has to see a tree that stopped holding together.

Four failures shipped here without anything noticing, and each of them is a
question a reader asks:

* a relative link that points at a page which was renamed — the text still reads
  as an instruction, and the reader finds out otherwise;
* a page no index reaches — `docs/` accumulated audit records, and nothing told a
  reader which page was live guidance and which was history;
* a migration reference that is stale — the readiness page named a revision as
  the end of the chain while the tree had already moved past it, so an operator
  planning an upgrade had two answers and no way to choose;
* a page named in prose that the repository no longer has — the alerts runbook was
  folded into `README.md` and `docs/observability.md` kept sending an operator on
  call to the page it used to live on, in backticks, where no link rule reaches;
* a fragment that names no section — the link resolves to the right page and
  drops the reader at its top, so the instruction it belongs to reads as current
  while the paragraph behind it has moved;
* a block that renders as text — an unclosed fence swallows every heading after
  it, and a table row one cell short loses the column a reader came for.

Each test below builds the smallest checkout that demonstrates one of them. The
shipped tree is asserted to be clean as well, which is what keeps the gate from
being a rule nobody satisfies.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Dict

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_GATE = _ROOT / "scripts" / "check_docs_consistency.py"

if not _GATE.is_file():
    # The dev overlay mounts the repository's scripts/ read-only for this suite;
    # a trimmed checkout cannot answer the question.
    pytest.skip(
        f"not a repository checkout: {_GATE.name} missing", allow_module_level=True
    )


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gate = _load(_GATE, "opendrp_test_check_docs_consistency")

#: A two-revision chain with one head: the smallest tree that exercises the head
#: rule. Invented rather than quoted from the shipped chain, which is a single
#: revision now and would make the rule untestable here.
_REVISIONS = {
    "backend/alembic/versions/0001_initial_schema.py": (
        'revision = "0001_initial_schema"\ndown_revision = None\n'
    ),
    "backend/alembic/versions/0002_add_widget_columns.py": (
        'revision = "0002_add_widget_columns"\n'
        'down_revision = "0001_initial_schema"\n'
    ),
}


def _checkout(tmp_path: Path, files: Dict[str, str], **revisions: str) -> Path:
    """Write a minimal documentation tree and return its root."""
    content = dict(_REVISIONS)
    content.update(revisions)
    for relative, text in {**content, **files}.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


# ==============================================================================
# The shipped tree
# ==============================================================================
@pytest.mark.skipif(
    # `_ROOT` is the checkout root on a real clone and `/` inside the test
    # container, where the mounts are partial: an empty tree there is a fact
    # about the container, not a finding about the documentation.
    _ROOT.parent == _ROOT
    or not (_ROOT / "docker-compose.yml").is_file()
    or not (_ROOT / "backend" / "alembic").is_dir(),
    reason="not a repository checkout (the test container mounts the backend subtree)",
)
def test_the_shipped_documentation_tree_is_clean() -> None:
    assert gate.check(_ROOT) == []


# ==============================================================================
# Links
# ==============================================================================
def test_compose_service_in_executable_example(tmp_path: Path) -> None:
    root = _checkout(tmp_path, {
        "docker-compose.yml": "services:\n  backend:\n    image: local\nvolumes:\n  old-worker:\n",
        "README.md": (
            "```bash\ndocker compose -f docker-compose.yml up -d backend old-worker\n"
            "docker compose exec -T backend python -m scripts.example\n```\n"
        ),
    })
    errors = gate.check(root)
    assert len(errors) == 1
    assert "old-worker" in errors[0]


def test_a_link_that_points_nowhere_is_reported(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            # One link resolves and one does not, so the finding is the broken one
            # rather than a page nothing reaches.
            "README.md": (
                "# OpenDRP\n\n"
                "See [the runbook](docs/deployment.md) and [the config](docs/configuration.md).\n"
            ),
            "docs/configuration.md": "# Configuration\n",
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "docs/deployment.md" in failures[0]
    assert "does not resolve" in failures[0]


def test_a_link_inside_a_fenced_block_is_not_a_link(tmp_path: Path) -> None:
    """A `[x](y)` in a code sample is an example, not a page to maintain."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "See [the runbook](docs/deployment.md).\n\n"
                "```markdown\n[example](docs/does-not-exist.md)\n```\n"
            ),
            "docs/deployment.md": "# Deployment\n",
        },
    )

    assert gate.check(root) == []


def test_a_query_is_stripped_before_resolving(tmp_path: Path) -> None:
    """A query names a view of a page, not a different page."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[config](docs/configuration.md?plain=1#configuration)\n"
            ),
            "docs/configuration.md": "# Configuration\n",
        },
    )

    assert gate.check(root) == []


# ==============================================================================
# Anchors
# ==============================================================================
def test_an_anchor_no_heading_answers_to_is_reported(tmp_path: Path) -> None:
    """The page resolves, the section does not: the reader lands at the top."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[at the top](docs/deployment.md)\n\n"
                "See [pooling](docs/configuration.md#database-pool-budget).\n"
            ),
            "docs/deployment.md": "# Deployment\n",
            "docs/configuration.md": "# Configuration\n\n## Pooling\n",
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "README.md:5" in failures[0]
    assert "database-pool-budget" in failures[0]


def test_a_heading_anchor_passes(tmp_path: Path) -> None:
    """`#documentation` is how GitHub slugs the heading `Documentation`."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "See [the docs](#documentation) and [config](docs/configuration.md#configuration).\n"
                "\n## Documentation\n"
            ),
            "docs/configuration.md": "# Configuration\n",
        },
    )

    assert gate.check(root) == []


def test_a_repeated_heading_is_disambiguated_the_way_github_does(tmp_path: Path) -> None:
    """The second `Notes` section is `#notes-1`, not `#notes`."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[second](docs/page.md#notes-1)\n",
            "docs/page.md": "# Page\n\n## Notes\n\ntext\n\n## Notes\n\nmore\n",
        },
    )

    assert gate.check(root) == []


def test_an_anchor_a_page_declares_by_hand_passes(tmp_path: Path) -> None:
    """A page may name a place that has no heading of its own."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[here](docs/page.md#release-checklist)\n",
            "docs/page.md": (
                "# Page\n\n<a name=\"release-checklist\"></a>\n\nFollow it.\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_a_broken_anchor_inside_a_fenced_block_is_an_example(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[page](docs/page.md)\n\n"
                "```markdown\n[example](docs/page.md#not-a-section)\n```\n"
            ),
            "docs/page.md": "# Page\n",
        },
    )

    assert gate.check(root) == []


def test_an_internal_record_may_anchor_a_heading_that_is_gone(tmp_path: Path) -> None:
    """A dated record links to the sections of its own time; that is the record."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[records](docs/internal/README.md) and [config](docs/configuration.md)\n"
            ),
            "docs/internal/README.md": (
                "# Internal records\n\n[audit](audit.md)\n"
            ),
            "docs/internal/audit.md": (
                "# Audit\n\nThe budget lived in "
                "[the old section](../configuration.md#pool-budget).\n"
            ),
            "docs/configuration.md": "# Configuration\n\n## Pool\n",
        },
    )

    assert gate.check(root) == []


# ==============================================================================
# Fences and tables
# ==============================================================================
def test_an_unclosed_fence_is_reported_where_it_opened(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "```bash\ndocker compose up -d\n"
                "\n## After it starts\n\nThe page continues.\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "README.md:3" in failures[0]
    assert "never" in failures[0]


def test_a_fence_is_closed_only_by_its_own_marker(tmp_path: Path) -> None:
    """A `~~~` inside a ```-block is sample text, not the close."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "```text\n~~~\nstill inside\n"
                "\n## A heading the reader never sees\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "README.md:3" in failures[0]


def test_a_table_row_with_a_missing_cell_is_reported(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "| Setting | Default | Note |\n"
                "|---|---|---|\n"
                "| `MAX_PAGE_SIZE` | 200 |\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "README.md:5" in failures[0]
    assert "2 cell(s)" in failures[0]


def test_a_blank_line_inside_a_table_is_reported(tmp_path: Path) -> None:
    """GFM ends a table at a blank line: the rows after it render as pipes.

    The register carried five of them, so forty-four findings — and two rows with
    an extra unescaped pipe among them — were a paragraph nobody checked, while
    `check_tables` walked only the first thirty-three rows and reported nothing.
    A gate whose message promises "every table row matches its header" has to see
    the rows that are not in the table any more.
    """
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "| Setting | Default |\n"
                "|---|---|\n"
                "| `A` | 1 |\n"
                "\n"
                "| `B` | 2 |\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "README.md:6" in failures[0]
    assert "blank line" in failures[0]


def test_a_blank_line_before_a_new_table_is_not_a_finding(tmp_path: Path) -> None:
    """A header and its separator start a table; a gap before one is ordinary."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "| Setting | Default |\n"
                "|---|---|\n"
                "| `A` | 1 |\n"
                "\n"
                "| Other | Value |\n"
                "|---|---|\n"
                "| `B` | 2 |\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_a_blank_line_before_prose_with_a_pipe_is_not_a_finding(tmp_path: Path) -> None:
    """Prose that mentions a pipe is not a continuation of the table above it."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "| Setting | Default |\n"
                "|---|---|\n"
                "| `A` | 1 |\n"
                "\n"
                "A shell pipeline is written `a | b` and is not a table row.\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_a_table_inside_a_fence_is_an_example(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "```markdown\n| a | b |\n|---|---|\n| only one |\n```\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_an_escaped_pipe_is_text_not_a_separator(tmp_path: Path) -> None:
    """`10 000 rows \\| 1 MiB` is one cell, which is how a page writes it."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "| Limit | Value |\n"
                "|---|---|\n"
                "| Import | 1000 rows \\| 1 MiB |\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_a_header_and_separator_that_disagree_are_reported(tmp_path: Path) -> None:
    """GitHub renders the block as a paragraph, not as the matrix intended."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "| Setting | Default |\n"
                "|---|---|---|\n"
                "| `MAX_PAGE_SIZE` | 200 |\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "README.md:3" in failures[0]
    assert "2 cell(s)" in failures[0]
    assert "3" in failures[0]


# ==============================================================================
# Reachability
# ==============================================================================
def test_a_page_no_index_reaches_is_reported(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n",
            "docs/orphan.md": "# Orphan\n",
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "docs/orphan.md" in failures[0]
    assert "not reachable" in failures[0]


def test_the_internal_index_makes_a_record_reachable(tmp_path: Path) -> None:
    """The arrangement this repository actually uses for its audit records."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[records](docs/internal/README.md)\n",
            "docs/internal/README.md": "# Internal records\n\n[audit](audit-2026-01-01.md)\n",
            "docs/internal/audit-2026-01-01.md": "# Audit\n",
        },
    )

    assert gate.check(root) == []


def test_a_tree_without_any_index_is_reported(tmp_path: Path) -> None:
    root = _checkout(tmp_path, {"docs/page.md": "# Page\n"})

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "no index found" in failures[0]


def test_root_instruction_files_need_no_inbound_link(tmp_path: Path) -> None:
    """`CONTRIBUTING.md` and `AGENTS.md` are landed on, not linked to."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n",
            "CONTRIBUTING.md": "# Contributing\n",
            "AGENTS.md": "# Agents\n",
        },
    )

    assert gate.check(root) == []


# ==============================================================================
# Migration references
# ==============================================================================
def test_a_revision_that_does_not_exist_is_reported(tmp_path: Path) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[page](docs/page.md)\n",
            "docs/page.md": "# Page\n\nShipped in `0042_a_revision_that_never_was`.\n",
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "0042_a_revision_that_never_was" in failures[0]


def test_a_stale_head_claim_is_reported(tmp_path: Path) -> None:
    """The defect this rule was written for, in the words it was written in."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[readiness](docs/production-readiness.md)\n",
            "docs/production-readiness.md": (
                "# Readiness\n\n"
                "The current migration head is `0001_initial_schema` (two revisions).\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "0002_add_widget_columns" in failures[0]
    assert "0001_initial_schema" in failures[0]


def test_an_internal_record_may_quote_the_head_it_was_written_against(
    tmp_path: Path,
) -> None:
    """History is allowed to be history: that is the whole point of the directory."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n",
            "docs/internal/README.md": "# Internal records\n\n[audit](audit.md)\n",
            "docs/internal/audit.md": (
                "# Audit\n\nAt the time of writing, migrations through "
                "`0001_initial_schema` were the state of the tree.\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_an_internal_record_may_cite_a_revision_the_baseline_absorbed(
    tmp_path: Path,
) -> None:
    """A record names the chain of its own time; rewriting it would falsify it."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[records](docs/internal/README.md)\n",
            "docs/internal/README.md": "# Internal records\n\n[audit](audit.md)\n",
            "docs/internal/audit.md": (
                "# Audit\n\n"
                "The matching indexes shipped in `0010_report_reliability`.\n"
            ),
        },
    )

    assert gate.check(root) == []


# ==============================================================================
# Pages named in prose
# ==============================================================================
def test_a_page_a_document_names_but_the_tree_lacks_is_reported(
    tmp_path: Path,
) -> None:
    """The defect this rule was written for, in the words it was written in."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[alerts](docs/alerts.md)\n",
            "docs/alerts.md": (
                "# Alerts\n\nReconcile it, then release the recipient "
                "(`docs/alerts-settings-operations.md`).\n"
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "docs/alerts-settings-operations.md" in failures[0]
    assert "no such file exists" in failures[0]


def test_a_page_name_inside_a_fenced_block_is_an_example(tmp_path: Path) -> None:
    """A command or a sample that happens to end in `.md` names nothing."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[page](docs/page.md)\n\n"
                "```text\ngrep -r 'docs/does-not-exist.md' .\n```\n"
            ),
            "docs/page.md": "# Page\n",
        },
    )

    assert gate.check(root) == []


def test_a_page_name_beside_its_own_page_resolves(tmp_path: Path) -> None:
    """`security.md` written in `docs/` is the sibling page, not a missing root."""
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[config](docs/configuration.md) and [security](docs/security.md)\n"
            ),
            "docs/configuration.md": "# Configuration\n\nSee `security.md`.\n",
            "docs/security.md": "# Security\n",
        },
    )

    assert gate.check(root) == []


def test_a_broken_link_to_a_page_is_reported_once(tmp_path: Path) -> None:
    """One broken reference is one finding, however the gate reaches it."""
    root = _checkout(
        tmp_path,
        {"README.md": "# OpenDRP\n\n[runbook](docs/missing.md)\n"},
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "does not resolve" in failures[0]


def test_an_internal_record_may_name_a_page_that_was_removed(
    tmp_path: Path,
) -> None:
    """A dated record names the pages of its own time; that is the record."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[records](docs/internal/README.md)\n",
            "docs/internal/README.md": "# Internal records\n\n[audit](audit.md)\n",
            "docs/internal/audit.md": (
                "# Audit\n\n`docs/operations.md` carried what `README.md` now carries.\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_the_changelog_may_name_the_page_it_deleted(tmp_path: Path) -> None:
    """An entry stating a deletion is the entry doing its job."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n",
            "CHANGELOG.md": (
                "# Changelog\n\n"
                "## [0.2.0]\n\n"
                "- **`docs/refactoring-baseline.md` is deleted.**\n"
            ),
        },
    )

    assert gate.check(root) == []


def test_an_external_url_ending_in_markdown_is_not_a_page_name(
    tmp_path: Path,
) -> None:
    root = _checkout(
        tmp_path,
        {
            "README.md": (
                "# OpenDRP\n\n"
                "[upstream](https://example.invalid/notes/page.md) is theirs.\n"
            )
        },
    )

    assert gate.check(root) == []


def test_an_ambiguous_chain_is_reported_rather_than_guessed(tmp_path: Path) -> None:
    """Two heads mean the head rule cannot be applied, and that is a finding."""
    root = _checkout(
        tmp_path,
        {
            "README.md": "# OpenDRP\n\n[page](docs/page.md)\n",
            "docs/page.md": "# Page\n",
            "backend/alembic/versions/0002_other_branch.py": (
                'revision = "0002_other_branch"\ndown_revision = "0001_initial_schema"\n'
            ),
        },
    )

    failures = gate.check(root)

    assert len(failures) == 1, failures
    assert "head(s)" in failures[0]
