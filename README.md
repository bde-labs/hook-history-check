# Hook history check

Find npm install hooks and hidden dot-named scripts that a commit added, even when a later commit removed them again.

[![Checks](https://github.com/bde-labs/hook-history-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/hook-history-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/hook-history-check hook-history-check history.log

# Or install the command
pipx install git+https://github.com/bde-labs/hook-history-check

# Or run from a clone
git clone https://github.com/bde-labs/hook-history-check.git && cd hook-history-check
python3 -B -m hook_history_check samples/clean.log
bash check    # unit tests plus the sample runs
```

A clean sample (exit 0):

```console
$ python3 -B -m hook_history_check samples/clean.log
no install-hook signals
```

A sample with findings (exit 1):

```console
$ python3 -B -m hook_history_check samples/pattern.log
2222222222222222222222222222222222222222: hook-added: package.json:6: added "postinstall" line
2222222222222222222222222222222222222222: hidden-run: package.json:6: added line runs a dot-named local file
2222222222222222222222222222222222222222: transient: hook-added package.json:6 was removed again in 3333333333333333333333333333333333333333
...
summary: 6 findings in 4 commits
```

## Details

Run `python3 -B -m hook_history_check FILE` from this directory. Use `-` for standard input. The input is a `git log -p --reverse` history or a unified diff. The tool reads only the history supplied, and never runs git, npm, or scripts. Samples are synthetic only.

To identify removals in descendant commits and inspect merge commits, include parent IDs and merge diffs with `git log -p --reverse --diff-merges=first-parent --format='commit %H parents:%P'` (or `-m`). A history without parent IDs still reports additions, but cannot prove transient removals. Supply intermediate commits so the tool can establish their ancestry.
The tool reports multiline hook additions, but does not infer their later removal from partial diffs.
It reports redirect examples as commands only when the diff establishes their `scripts` scope. When scope is unknown, it reports `unreadable-diff`. A retained hook key prevents a transient-removal claim when formatting changes obscure its original line.
The tool reports dot-named scripts when it can identify execution in a root `scripts` command. Script suffixes are `.sh`, `.bash`, `.zsh`, `.js`, `.cjs`, `.mjs`, `.ts`, `.cts`, `.mts`, `.py`, `.pl`, `.rb`, `.php` and `.ps1`. A new extensionless dot-file with Git mode `100755` is also reported as `hidden-file`. A command that runs an extensionless dot-file is not reported as `hidden-run`. It reports uncertain execution or script scope as `unreadable-diff`. Uncertainty is judged per pipeline: a command substitution, an interpreter, or a pipe or redirection in one list item (split at outer `;`, `&`, `&&`, `||` and newlines; a newline after `|` or `|&` continues the pipeline) does not make a dot file name in another list item uncertain. Text inside quotes, `(...)`, `$(...)`, `${...}`, backquotes and compound commands (`{ ...; }`, `if`/`fi`, `case`/`esac`, `for`/`while`/`until`/`select` ... `done`) is never split. A command with an unquoted heredoc is judged as a whole; a quoted `<<` is plain text, and `<<` inside `$((...))` is an arithmetic shift. An `esac` word closes a `case` only in command position or right after the case's `in`, so `echo esac` inside a case branch does not end it.

This is decision support only. A new `prepare` hook, such as one for Git hooks tooling, can be legitimate. A dependency literally named like a hook key (npm has a package named `install`) is a false positive. Keys written with JSON escapes such as `"post\u0069nstall"` and values that build a file name at run time are not seen. Renames and copies are not read as new files. Combined merge diffs and patchless merge commits are reported as unreadable. Whether pnpm and Yarn run the root project's own hooks exactly as npm does was not checked.

Nested-shell command position inspection is bounded to 65,536 characters and 4,096 tokens. When it cannot inspect a command that contains `/dev/null`, it reports `unreadable-diff`. A shell command behind an unknown wrapper is treated as uncertain. The tool does not execute the command to resolve that uncertainty.

A hunkless Git block for an empty file is accepted when its `index` line pairs an all-zero hash with a prefix of the empty-blob hash, abbreviated to Git's minimum of 4 characters or more (as with `--abbrev=4`).

In a standard unified diff, an epoch timestamp is treated as a missing file, as used by `diff -N`. A real file with that timestamp can be mistaken for a new or deleted file. For recursive diffs, matching path suffixes are used to align old and new directory roots. Recursive `Only in` entries are reported as unreadable because they do not contain file contents. A headerless add or delete with `/dev/null` and an `a/` or `b/` path has an ambiguous prefix; matches that depend on removing it are reported as possible removals.

Exit codes: 0 means no signals, 1 means findings, and 2 means an input or usage error.

## Contributing

Bug reports and false-positive or false-negative cases are welcome. Open an issue at https://github.com/bde-labs/hook-history-check/issues. For questions and ideas, use https://github.com/bde-labs/hook-history-check/discussions. Please use synthetic samples only.
