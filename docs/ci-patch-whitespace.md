# A green CI run does not mean the board boots

A whitespace gate rejected a valid unified diff. Nothing in that failure proved the U-Boot change was bad: the gate was reading the patch file as new text, not applying it. A context line begins with a space in unified diff syntax. If the original line starts with a tab, the patch therefore contains a space followed by a tab.

For patch files where this is expected, apply a narrow Git attribute, for example:

    patches/demo.patch whitespace=-space-before-tab

That disables the space-before-tab rule for this one path. It leaves trailing whitespace checks active for the patch, and leaves ordinary source files under the original policy. In a shallow checkout, compare the empty tree with HEAD for a whole-tree check instead of assuming HEAD's parent is available.

## Reproduce the distinction

Run from the root of this repository with Python 3 and Git. The script creates an isolated temporary Git repository, uses a patch about a fictional banner, and verifies four separate outcomes. No firmware, hardware, dependencies or network are needed. It does not modify this checkout.

    python examples/check_patch_whitespace.py

| Case | Expected |
| --- | --- |
| A valid patch contains a tab-indented context line | Git can apply the patch; the default text gate reports space-before-tab |
| Apply a whitespace attribute to that exact patch path | The same bytes now pass |
| Add actual trailing whitespace inside the patch | The gate still fails |
| Use space before tab in a normal source file | The gate still fails |

This is a whitespace regression check. It compiles nothing, applies no firmware patch to a product, and does not check the board's boot path.
