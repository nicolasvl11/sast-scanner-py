"""Rules for shell calls through ProcessBuilder, HTML templates and configuration files."""
import pytest

from scanner.engine import Scanner


def rules_found(tmp_path, filename, line):
    path = tmp_path / filename
    path.write_text(line + "\n", encoding="utf-8")
    return [f.rule_id for f in Scanner().scan_path(str(tmp_path))]


@pytest.mark.parametrize("line", [
    'new ProcessBuilder(shell, "-c", command).start();',
    'new ProcessBuilder("cmd.exe", "/c", command);',
])
def test_shell_with_variable_command_is_reported(tmp_path, line):
    assert rules_found(tmp_path, "A.java", line) == ["CMD-001"]


@pytest.mark.parametrize("line", [
    'new ProcessBuilder("sh", "-c", "uptime").start();',
    'new ProcessBuilder("git", "status").start();',
])
def test_fixed_command_is_not_reported(tmp_path, line):
    assert rules_found(tmp_path, "A.java", line) == []


@pytest.mark.parametrize("line, expected", [
    ('<h1 th:utext="${note.title}"></h1>', ["XSS-002"]),
    ("<p>{{ comment | safe }}</p>", ["XSS-006"]),
    ('<h1 th:text="${note.title}"></h1>', []),
    ("<!-- th:utext = unescaped HTML -->", []),
    ('<input type="password" name="password">', []),
])
def test_html_templates(tmp_path, line, expected):
    assert rules_found(tmp_path, "view.html", line) == expected


@pytest.mark.parametrize("filename, line", [
    ("application.yml", '    secret: "change-me-1234"'),
    ("application.yml", "  password: bugvault"),
    ("docker-compose.yaml", "      POSTGRES_PASSWORD: bugvault"),
    ("docker-compose.yml", "      - DB_PASSWORD=bugvault"),
    ("application.properties", "spring.datasource.password=bugvault"),
])
def test_secret_in_config_is_reported(tmp_path, filename, line):
    assert len(rules_found(tmp_path, filename, line)) == 1


@pytest.mark.parametrize("line", [
    "password: ${DB_PASSWORD}",
    'password: "${DB_PASSWORD}"',
    "password: ${{ secrets.DB_PASSWORD }}",
    "password:",
    "password: # set at deploy time",
    "# password: old-value",
    "secrets: inherit",
    "id-token: write",
    "token-expiration-ms: 86400000",
    "use-password: true",
])
def test_config_without_a_literal_secret_is_not_reported(tmp_path, line):
    assert rules_found(tmp_path, "application.yml", line) == []
