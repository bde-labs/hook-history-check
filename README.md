# Hook history check

Run `python3 -B -m hook_history_check FILE` from this directory. Use `-` for standard input. The input is a `git log -p --reverse` history or a unified diff. The tool reads only the history supplied, and never runs git, npm, or scripts. Samples are synthetic only.

To identify removals in descendant commits and inspect merge commits, include parent IDs and merge diffs with `git log -p --reverse --diff-merges=first-parent --format='commit %H parents:%P'` (or `-m`). A history without parent IDs still reports additions, but cannot prove transient removals. Supply intermediate commits so the tool can establish their ancestry.
The tool reports multiline hook additions, but does not infer their later removal from partial diffs.
It reports redirect examples as commands only when the diff establishes their `scripts` scope. When scope is unknown, it reports `unreadable-diff`. A retained hook key prevents a transient-removal claim when formatting changes obscure its original line.
The tool reports dot-named scripts when it can identify execution in a root `scripts` command. Script suffixes are `.sh`, `.bash`, `.zsh`, `.js`, `.cjs`, `.mjs`, `.ts`, `.cts`, `.mts`, `.py`, `.pl`, `.rb`, `.php` and `.ps1`. A new extensionless dot-file with Git mode `100755` is also reported as `hidden-file`. A command that runs an extensionless dot-file is not reported as `hidden-run`. It reports uncertain execution or script scope as `unreadable-diff`.

This is decision support only. A new `prepare` hook, such as one for Git hooks tooling, can be legitimate. A dependency literally named like a hook key (npm has a package named `install`) is a false positive. Keys written with JSON escapes such as `"post\u0069nstall"` and values that build a file name at run time are not seen. Renames and copies are not read as new files. Combined merge diffs and patchless merge commits are reported as unreadable. Whether pnpm and Yarn run the root project's own hooks exactly as npm does was not checked.

Nested-shell command position inspection is bounded to 65,536 characters and 4,096 tokens. When it cannot inspect a command that contains `/dev/null`, it reports `unreadable-diff`. A shell command behind an unknown wrapper is treated as uncertain. The tool does not execute the command to resolve that uncertainty.

In a standard unified diff, an epoch timestamp is treated as a missing file, as used by `diff -N`. A real file with that timestamp can be mistaken for a new or deleted file. For recursive diffs, matching path suffixes are used to align old and new directory roots. Recursive `Only in` entries are reported as unreadable because they do not contain file contents. A headerless add or delete with `/dev/null` and an `a/` or `b/` path has an ambiguous prefix; matches that depend on removing it are reported as possible removals.

Exit codes: 0 means no signals, 1 means findings, and 2 means an input or usage error.
