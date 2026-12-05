#!/usr/bin/env python3
"""Tests of check.py. Run: python3 tools/rules/test_check.py"""
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check  # noqa: E402

RULES = """
[size]
file_lines = 10
test_file_lines = 20
struct_fields = 2
type_methods = 2
exclude = ["third_party/"]

[clippy]
too_many_lines = 80
excessive_nesting = 5
too_many_arguments = 5
nesting_override = { "crates/ui" = 7 }
"""

LINTS = "\n".join(f'{name} = "warn"' for name in check.REQUIRED_LINTS)
WORKSPACE = f'[workspace]\nmembers = ["crates/*"]\n\n[workspace.lints.clippy]\n{LINTS}\n'
MEMBER = '[package]\nname = "x"\n\n[lints]\nworkspace = true\n'
CLIPPY = "too-many-lines-threshold = 80\nexcessive-nesting-threshold = 5\ntoo-many-arguments-threshold = 5\n"
LIB = check.ROOT_HEADER + "\n"


def write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")


def clean_tree() -> dict[str, str]:
    return {
        "rules.toml": RULES,
        "Cargo.toml": WORKSPACE,
        "clippy.toml": CLIPPY,
        "crates/core/Cargo.toml": MEMBER,
        "crates/core/src/lib.rs": LIB,
        "crates/ui/Cargo.toml": MEMBER,
        "crates/ui/clippy.toml": CLIPPY.replace("nesting-threshold = 5", "nesting-threshold = 7"),
        "crates/ui/src/lib.rs": LIB,
    }


class Reading(unittest.TestCase):
    def test_comments_and_literals_are_blanked_but_lines_stay(self):
        src = 'let a = "unsafe {"; // unsafe\n/* struct X { a: u8 } /* nested */ */\nlet c = \'{\'; let r = r#"impl "x" {"#;\n'
        code = check.strip_code(src)
        self.assertEqual(len(code), len(src))
        self.assertEqual(code.count("\n"), src.count("\n"))
        for word in ("unsafe", "struct", "impl", "{"):
            self.assertNotIn(word, code)

    def test_lifetimes_are_not_taken_for_char_literals(self):
        code = check.strip_code("fn f<'a>(x: &'a str) -> &'a str { x }\nlet c = 'x';")
        self.assertIn("fn f<'a>(x: &'a str) -> &'a str { x }", code)
        self.assertNotIn("'x'", code)

    def test_struct_fields_count_named_fields_only(self):
        code = check.strip_code(
            """
            struct Unit;
            struct Tuple(u8, u8);
            pub struct Wide<T: Clone> where T: Send {
                #[serde(rename = "a", default)]
                pub a: HashMap<String, Vec<(u8, u8)>>,
                b: fn(u8, u8) -> u8,
                pub(crate) c: [u8; 4],
            }
            """
        )
        self.assertEqual(check.struct_fields(code), [("Wide", 3)])

    def test_methods_are_summed_per_type_and_trait_impls_are_skipped(self):
        code = check.strip_code(
            """
            impl Screen {
                pub fn new() -> Self { fn helper() {} Self }
                async fn draw(&self, f: impl Fn()) {}
            }
            impl<T> Screen<T> { pub(crate) const fn id(&self) -> u8 { 0 } }
            impl Drop for Screen { fn drop(&mut self) {} }
            fn free(x: impl Iterator<Item = u8>) -> impl Iterator<Item = u8> { x }
            """
        )
        self.assertEqual(dict(check.inherent_methods(code)), {"Screen": 3})

    def test_lint_attributes_are_found_in_every_shape(self):
        src = textwrap.dedent(
            """
            #[expect(clippy::too_many_lines, clippy::excessive_nesting, reason = "legacy")]
            fn a() {}
            #[cfg_attr(windows, expect(clippy::too_many_arguments, reason = "legacy"))]
            fn b() {}
            #[allow(
                clippy::unwrap_used,
            )]
            fn c() {}
            // #[allow(clippy::todo)] in a comment does not count
            """
        )
        found = check.lint_attributes(src, check.strip_code(src))
        self.assertEqual(
            [(a.kind, a.lints) for a in found],
            [("expect", ("too_many_lines", "excessive_nesting")), ("expect", ("too_many_arguments",)), ("allow", ("unwrap_used",))],
        )


class Tree(unittest.TestCase):
    def run_check(self, files: dict[str, str], base: dict[str, str] | None = None) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git = ["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run([*git, "init", "-q"], check=True)
            args = ["--root", tmp]
            if base is not None:
                write(repo, base)
                subprocess.run([*git, "add", "-A"], check=True)
                subprocess.run([*git, "commit", "-q", "-m", "base"], check=True)
                for rel in base:
                    if rel not in files:
                        (repo / rel).unlink()
                args += ["--base", "HEAD"]
            write(repo, files)
            done = subprocess.run([sys.executable, check.__file__, *args], capture_output=True, text=True)
            return done.returncode, done.stdout + done.stderr

    def test_clean_tree_passes(self):
        code, out = self.run_check(clean_tree())
        self.assertEqual(code, 0, out)

    def test_tree_without_rules_is_left_alone(self):
        code, out = self.run_check({"src/lib.rs": "fn main() {}\n"})
        self.assertEqual(code, 0, out)
        self.assertIn("not under the coding rules yet", out)

    def test_settings_that_switch_the_rules_off_fail(self):
        cases = {
            "lint removed": ("Cargo.toml", WORKSPACE.replace('unwrap_used = "warn"\n', ""), "unwrap_used"),
            "lint allowed": ("Cargo.toml", WORKSPACE + 'too_many_arguments = "allow"\n', "allows too_many_arguments"),
            "member opts out": ("crates/core/Cargo.toml", '[package]\nname = "x"\n', "workspace = true"),
            "threshold drifts": ("clippy.toml", CLIPPY.replace("= 80", "= 200"), "too-many-lines-threshold must be 80"),
            "crate conf loses a key": ("crates/ui/clippy.toml", "excessive-nesting-threshold = 7\n", "too-many-lines-threshold must be 80"),
            "allow of a governed lint": ("crates/core/src/a.rs", "#[allow(clippy::too_many_lines)]\nfn a() {}\n", "`allow` of a governed lint"),
            "crate root without the test line": ("crates/core/src/lib.rs", "", "crate root without"),
            "test target without the header": ("crates/core/tests/t.rs", "#[test]\nfn t() {}\n", "test target without"),
        }
        for name, (rel, text, expected) in cases.items():
            with self.subTest(name):
                files = clean_tree() | {rel: text}
                code, out = self.run_check(files)
                self.assertEqual(code, 1, out)
                self.assertIn(expected, out)

    def test_the_test_header_is_accepted_however_rustfmt_wraps_it(self):
        wrapped = "#![allow(\n    " + ",\n    ".join(f"clippy::{n}" for n in check.TEST_ALLOWED) + "\n)]\n"
        code, out = self.run_check(clean_tree() | {"crates/core/tests/t.rs": wrapped})
        self.assertEqual(code, 0, out)

    def test_excluded_code_is_not_counted(self):
        code, out = self.run_check(clean_tree() | {"third_party/x/src/lib.rs": "#[allow(clippy::todo)]\nfn a() {}\n" + "\n" * 50})
        self.assertEqual(code, 0, out)

    def test_nothing_may_get_worse_than_the_base(self):
        base = clean_tree() | {"crates/core/src/big.rs": "\n" * 15}
        cases = {
            "a legacy file grows": ({"crates/core/src/big.rs": "\n" * 16}, 1, "file lines: the total over the limit grew"),
            "a new file is over the limit": ({"crates/core/src/new.rs": "\n" * 11}, 1, "file lines"),
            "a new marker": ({"crates/core/src/a.rs": '#[expect(clippy::too_many_lines, reason = "x")]\nfn a() {}\n'}, 1, "#[expect(clippy::too_many_lines)]: 1 markers, 0 on the base"),
            "a new unsafe file": ({"crates/core/src/a.rs": "fn a() { unsafe { b() } }\n"}, 1, "unsafe: 1 files"),
            "a struct over the limit": ({"crates/core/src/a.rs": "struct A { a: u8, b: u8, c: u8 }\n"}, 1, "struct fields"),
            "a type over the limit": ({"crates/core/src/a.rs": "impl A { fn a() {} fn b() {} fn c() {} }\n"}, 1, "type methods"),
            "a limit raised": ({"rules.toml": RULES.replace("file_lines = 10", "file_lines = 100")}, 1, "file_lines raised from 10 to 100"),
            "code taken out of the rules": ({"rules.toml": RULES.replace('["third_party/"]', '["third_party/", "crates/core/"]')}, 1, "exclude gained"),
            "a legacy file shrinks": ({"crates/core/src/big.rs": "\n" * 12}, 0, "OK"),
            "growth paid for elsewhere in the same change": (
                {"crates/core/src/big.rs": "\n" * 11, "crates/core/src/other.rs": "\n" * 10},
                0,
                "OK",
            ),
            "a big file split in two, both still over, total smaller": (
                {"crates/core/src/big.rs": "\n" * 12, "crates/core/src/big2.rs": "\n" * 12},
                0,
                "OK",
            ),
        }
        for name, (changes, expected_code, expected) in cases.items():
            with self.subTest(name):
                code, out = self.run_check(base | changes, base=base)
                self.assertEqual(code, expected_code, out)
                self.assertIn(expected, out)

    def test_a_marker_may_move_but_the_count_per_lint_may_not_grow(self):
        marked = '#[expect(clippy::too_many_lines, reason = "legacy")]\nfn a() {}\n'
        base = clean_tree() | {"crates/core/src/a.rs": marked}
        moved = clean_tree() | {"crates/core/src/b.rs": marked}
        code, out = self.run_check(moved, base=base)
        self.assertEqual(code, 0, out)
        other_lint = clean_tree() | {"crates/core/src/a.rs": marked.replace("too_many_lines", "too_many_arguments")}
        code, out = self.run_check(other_lint, base=base)
        self.assertEqual(code, 1, out)

    def test_the_first_change_that_brings_the_rules_in_is_not_compared(self):
        base = {"crates/core/src/lib.rs": "fn a() {}\n"}
        code, out = self.run_check(clean_tree() | {"crates/core/src/big.rs": "\n" * 500}, base=base)
        self.assertEqual(code, 0, out)
        self.assertIn("nothing to compare with yet", out)


if __name__ == "__main__":
    unittest.main()
