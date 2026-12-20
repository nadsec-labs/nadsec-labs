"""Show the difference between whitespace in a patch and in ordinary source."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

PATCH = (
    b"diff --git a/example.c b/example.c\n"
    b"--- a/example.c\n+++ b/example.c\n"
    b"@@ -1,3 +1,3 @@\n"
    b" const char *label(void) {\n"
    b" \t/* This is deliberately tab-indented context. */\n"
    b"-\treturn \"old\"; }\n"
    b"+\treturn \"new\"; }\n"
)


def run_demo(root):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    env.pop("GIT_CONFIG_COUNT", None)

    def git(*args, expected=0, contains=()):
        result = subprocess.run(
            ["git", "-c", "core.autocrlf=false", "-c",
             "core.whitespace=blank-at-eol,blank-at-eof,space-before-tab", *args],
            cwd=root, env=env, capture_output=True, text=True,
        )
        output = result.stdout + result.stderr
        if result.returncode != expected and not (
            expected == "nonzero" and result.returncode != 0
        ):
            raise RuntimeError(f"{args}: unexpected exit {result.returncode}\n{output}")
        for phrase in contains:
            if phrase not in output:
                raise RuntimeError(f"{args}: missing {phrase!r}\n{output}")
        return result

    git("init", "--quiet")
    (root / "example.c").write_bytes(
        b'const char *label(void) {\n\t/* This is deliberately tab-indented context. */\n\treturn "old"; }\n'
    )
    git("add", "example.c")
    git("-c", "user.name=Demo", "-c", "user.email=demo@example.invalid",
        "commit", "--quiet", "-m", "Synthetic baseline")
    (root / "patches").mkdir()
    patch_path = root / "patches/demo.patch"
    patch_path.write_bytes(PATCH)
    git("apply", "--check", str(patch_path))
    git("add", "patches/demo.patch")
    git("diff", "--cached", "--check", expected="nonzero",
        contains=("patches/demo.patch", "space before tab"))
    print("1. Valid patch, rejected by initial whitespace policy")

    (root / ".gitattributes").write_bytes(b"patches/demo.patch whitespace=-space-before-tab\n")
    git("add", ".gitattributes")
    git("diff", "--cached", "--check")
    if patch_path.read_bytes() != PATCH:
        raise RuntimeError("The exception must not change the patch bytes")
    print("2. Same patch passes with the path-specific attribute")

    patch_path.write_bytes(PATCH.replace(b'return "new"; }\n', b'return "new"; } \n'))
    git("add", "patches/demo.patch")
    git("diff", "--cached", "--check", expected="nonzero",
        contains=("patches/demo.patch", "trailing whitespace"))
    print("3. Trailing whitespace in the patch is still rejected")

    patch_path.write_bytes(PATCH)
    (root / "ordinary.c").write_bytes(b" \tint marker = 0;\n")
    git("add", "patches/demo.patch", "ordinary.c")
    git("diff", "--cached", "--check", expected="nonzero",
        contains=("ordinary.c", "space before tab"))
    print("4. Space before tab in ordinary source is still rejected")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="patch-whitespace-") as workdir:
        run_demo(Path(workdir))
