"""Plain PHP pages: a login script with no throttling (AUTH010) and database rows written into HTML (stored XSS)."""
from vibeaudit import Options, scan


def rules(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    res = scan(str(tmp_path), Options(offline=True, external="none", feedback=False, cache=False,
                                      min_severity="low", include_preview=True))
    return [(f.rule_id, f.message) for f in res.findings if f.file == name]


LOGIN = ("<?php\nif (isset($_GET['Login'])) {\n  $user = $_GET['username'];\n  $pass = md5($_GET['password']);\n"
         "  $q = \"SELECT * FROM `users` WHERE user = '$user' AND password = '$pass';\";\n%s}\n")


def test_login_without_throttle(tmp_path):
    assert any(r == "AUTH010" for r, _ in rules(tmp_path, "low.php", LOGIN % ""))


def test_login_with_delay_or_lockout(tmp_path):
    assert not any(r == "AUTH010" for r, _ in rules(tmp_path, "medium.php", LOGIN % "  sleep(2);\n"))
    assert not any(r == "AUTH010" for r, _ in rules(tmp_path, "imp.php", LOGIN % "  $total_failed_login = 3;\n"))


GUESTBOOK = ("<?php\nfunction book($result) {\n  $out = '';\n  while ($row = mysqli_fetch_row($result)) {\n"
             "    $name = %s;\n    $out .= \"<div id=\\\"c\\\">Name: {$name}<br /></div>\";\n  }\n  return $out;\n}\n")


def stored(found):
    return [m for r, m in found if r == "FE001" and "database" in m]


def test_stored_xss_from_row(tmp_path):
    assert stored(rules(tmp_path, "book.php", GUESTBOOK % "$row[0]"))


def test_escaped_row_is_fine(tmp_path):
    assert not stored(rules(tmp_path, "book.php", GUESTBOOK % "htmlspecialchars($row[0])"))
