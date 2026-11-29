import io
import unittest
from unittest.mock import patch
from typing import List, Tuple
from hook_history_check.load import InputError, decode_text, read_text
from hook_history_check.history import Commit, FileDiff, parse_history
from hook_history_check.analyze import analyze
from hook_history_check.report import render
from hook_history_check.cli import main


def block(path: str = 'package.json', body: str = '+"postinstall": "run"', header: str = '') -> str:
    lines = body.split('\n')
    old = sum(line.startswith(('-', ' ')) for line in lines)
    new = sum(line.startswith(('+', ' ')) for line in lines)
    return 'diff --git a/{0} b/{0}\n{1}--- a/{0}\n+++ b/{0}\n@@ -1,{3} +1,{4} @@\n{2}\n'.format(path, header, body, old, new)


def history(body: str, key: str = 'a') -> str:
    parent = chr(ord(key) - 1) * 40 if key in 'bcdef' else ''
    return 'commit ' + key * 40 + ' parents:' + parent + '\n' + body


def findings(body: str, path: str = 'package.json', header: str = '') -> List[str]:
    return [f.kind for f in analyze(parse_history(history(block(path, body, header))))]


def run(args: List[str], data: bytes = b'') -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    result = main(args, out, err, io.BytesIO(data))
    return result, out.getvalue(), err.getvalue()


class ToolTests(unittest.TestCase):
    def test_dependencies_lifecycle_inside_scripts(self) -> None:
        text = ' {\n   "scripts": {\n+    "dependencies": "node payload.js"\n   }\n }'
        self.assertIn('hook-added', findings(text))
        self.assertIn('hook-added', findings('+{"scripts":{"dependencies":"node payload.js"}}'))
        self.assertIn('hook-added', findings(r'+{"scripts":{"\u0064ependencies":"node payload.js"}}'))

    def test_top_level_dependencies_object_is_not_a_hook(self) -> None:
        text = ' {\n+  "dependencies": {"example": "1.0"}\n }'
        self.assertNotIn('hook-added', findings(text))

    def test_dependencies_string_with_unknown_scope_is_not_clean(self) -> None:
        self.assertTrue(set(findings('+"dependencies": "node payload.js"')) & {'hook-added', 'unreadable-diff'})
        self.assertIn('unreadable-diff', findings('+  "node payload.js"'))

    def test_visible_array_value_is_not_unknown_object_value(self) -> None:
        text = ' "files": [\n+  "README.md"\n ]'
        self.assertNotIn('unreadable-diff', findings(text))
        self.assertNotIn('unreadable-diff', findings('   "old.md",\n+  "new.md",\n   "other.md"'))

    def test_added_dependency_key_with_unseen_value_is_not_clean(self) -> None:
        self.assertIn('unreadable-diff', findings('+"dependencies":'))

    def test_added_scripts_object_with_unseen_tail_is_not_clean(self) -> None:
        text = ' {\n- "custom": {\n+ "scripts": {\n   "test": "ok",'
        self.assertIn('unreadable-diff', findings(text))

    def test_nested_non_root_scripts_are_not_lifecycle_hooks(self) -> None:
        self.assertNotIn('hook-added', findings(' {\n+  "config": {"scripts": {"dependencies": "run"}}\n }'))

    def test_renamed_root_scripts_object_activates_existing_hook(self) -> None:
        text = ' {\n-  "custom": {\n+  "scripts": {\n     "dependencies": "run"\n   }\n }'
        self.assertIn('hook-added', findings(text))

    def test_dependencies_hook_removal_is_transient(self) -> None:
        add = block(body=' {\n  "scripts": {\n+    "dependencies": "run"\n  }\n }')
        remove = block(body=' {\n  "scripts": {\n-    "dependencies": "run"\n  }\n }')
        self.assertIn('transient', [f.kind for f in analyze(parse_history(history(add) + history(remove, 'b')))])

    def test_dependencies_hook_retained_in_changed_one_line_json_is_not_transient(self) -> None:
        add = block(body='+{"name":"old","scripts":{"dependencies":"run"}}')
        change = block(body='-{"name":"old","scripts":{"dependencies":"run"}}\n+{"name":"new","scripts":{"dependencies":"run"}}')
        self.assertNotIn('transient', [f.kind for f in analyze(parse_history(history(add) + history(change, 'b')))])

    def test_read_bom_removed(self) -> None:
        self.assertEqual(decode_text(b'\xef\xbb\xbfhello'), 'hello')

    def test_read_not_utf8_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'not valid UTF-8'):
            decode_text(b'\xff')

    def test_read_exactly_8388608_bytes_ok(self) -> None:
        self.assertEqual(len(decode_text(b'a' * 8388608)), 8388608)

    def test_read_8388609_bytes_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'too large'):
            read_text('x', lambda path, limit: b'a' * limit)

    def test_read_oserror_raises(self) -> None:
        with patch('hook_history_check.load._read_bytes', side_effect=OSError):
            with self.assertRaisesRegex(InputError, 'cannot read input'):
                read_text('x')

    def test_parse_commits_split(self) -> None:
        self.assertEqual(len(parse_history(history(block()) + history(block(), 'b'))), 2)

    def test_parse_commit_decoration_ok(self) -> None:
        self.assertEqual(parse_history('commit ' + 'a' * 40 + ' (HEAD)\n')[0].hash, 'a' * 40)

    def test_sha256_history_keeps_both_commits_and_full_hashes(self) -> None:
        first, second = 'a' * 64, 'b' * 64
        text = ('commit ' + first + ' parents:\n' + block() + '\n'
                + 'commit ' + second + ' parents:' + first + '\n' + block(body='-"postinstall": "run"'))
        commits = parse_history(text)
        self.assertEqual([commit.hash for commit in commits], [first, second])
        self.assertIn('transient', [item.kind for item in analyze(commits)])

    def test_incomplete_hunks_fail_closed(self) -> None:
        prefix = '--- package.json\n+++ package.json\n'
        for body in ('@@ -1,2 +1,2 @@\n context\n',
                     '@@ -1,2 +1,2 @@\n context\n@@ -3 +3 @@\n same\n',
                     '@@ -0,0 +1 @@\n-one\n+two\n'):
            with self.subTest(body=body):
                code, output, error = run(['-'], (prefix + body).encode())
                self.assertEqual(code, 2)
                self.assertNotIn('no install-hook signals', output)
                self.assertIn('malformed hunk', error)

    def test_content_headers_without_hunk_fail_closed(self) -> None:
        text = 'diff --git a/package.json b/package.json\nindex 1234567..abcdef0 100644\n--- a/package.json\n+++ b/package.json\n'
        code, output, error = run(['-'], text.encode())
        self.assertEqual(code, 2)
        self.assertIn('no hunk', error)
        self.assertNotIn('no install-hook signals', output)

    def test_multiline_hook_key_and_colon(self) -> None:
        for body in ('+"postinstall"\n+: "node evil.js"', '+"postinstall"\n : "node evil.js"',
                     ' "postinstall"\n+: "node evil.js"', '+"postinstall"\n+\n+: "node evil.js"'):
            with self.subTest(body=body):
                self.assertIn('hook-added', findings(body))

    def test_multiline_hook_reformat_does_not_claim_removal(self) -> None:
        addition = block(body='+"postinstall"\n+: "run"')
        reformat = block(body='-"postinstall"\n-: "run"\n+"postinstall": "run"')
        items = analyze(parse_history(history(addition) + history(reformat, 'b')))
        self.assertNotIn('transient', [item.kind for item in items])

    def test_unrelated_branch_does_not_prove_transient(self) -> None:
        first = 'a' * 40
        root = '0' * 40
        text = ('commit ' + first + ' parents:' + root + '\n' + block()
                + 'commit ' + 'b' * 40 + ' parents:' + root + '\n' + block(body='-"postinstall": "run"'))
        self.assertNotIn('transient', [item.kind for item in analyze(parse_history(text))])

    def test_unknown_parents_do_not_prove_transient(self) -> None:
        text = 'commit ' + 'a' * 40 + '\n' + block() + 'commit ' + 'b' * 40 + '\n' + block(body='-"postinstall": "run"')
        self.assertNotIn('transient', [item.kind for item in analyze(parse_history(text))])

    def test_parse_plain_diff_is_no_commit(self) -> None:
        self.assertEqual(parse_history(block())[0].hash, 'no-commit')

    def test_standard_unified_diff_with_plain_paths_detects_hook(self) -> None:
        text = '--- package.json\n+++ package.json\n@@ -0,0 +1 @@\n+"postinstall": "run"\n'
        self.assertEqual([item.kind for item in analyze(parse_history(text))], ['hook-added'])

    def test_standard_unified_diff_with_git_prefix_detects_hook(self) -> None:
        text = '--- a/package.json\n+++ b/package.json\n@@ -0,0 +1 @@\n+"postinstall": "run"\n'
        self.assertEqual(analyze(parse_history(text))[0].path, 'package.json')

    def test_plain_unified_path_in_b_directory_is_preserved(self) -> None:
        patch = '--- b/package.json\n+++ b/package.json\n@@ -0,0 +1 @@\n+"install": "run"\n'
        text = history(patch) + history(block('b/package.json', '-"install": "run"'), 'b')
        items = analyze(parse_history(text))
        self.assertEqual(items[0].path, 'b/package.json')
        self.assertIn('transient', [item.kind for item in items])

    def test_ambiguous_new_path_can_match_later_git_path(self) -> None:
        patch = '--- /dev/null\n+++ b/.hidden.sh\n@@ -0,0 +1 @@\n+echo hi\n'
        text = history(patch) + history(block('.hidden.sh', '-echo hi', 'deleted file mode 100644\n'), 'b')
        items = analyze(parse_history(text))
        transient = next(item for item in items if item.kind == 'transient')
        self.assertIn('may have been removed', transient.text)

    def test_ambiguous_new_path_still_matches_literal_b_directory(self) -> None:
        patch = '--- /dev/null\n+++ b/.hidden.sh\n@@ -0,0 +1 @@\n+echo hi\n'
        text = history(patch) + history(block('b/.hidden.sh', '-echo hi', 'deleted file mode 100644\n'), 'b')
        items = analyze(parse_history(text))
        transient = next(item for item in items if item.kind == 'transient')
        self.assertIn('may have been removed', transient.text)

    def test_standard_unified_multi_file_blocks(self) -> None:
        text = ('--- a/other\n+++ b/other\n@@ -1 +1 @@\n-old\n+new\n'
                '--- a/package.json\n+++ b/package.json\n@@ -0,0 +1 @@\n+"prepare": "run"\n')
        commits = parse_history(text)
        self.assertEqual([f.path for f in commits[0].files], ['other', 'package.json'])
        self.assertEqual([item.kind for item in analyze(commits)], ['hook-added'])

    def test_recursive_unified_diff_with_command_headers(self) -> None:
        text = ('diff -ru old/other new/other\n--- old/other\n+++ new/other\n@@ -1 +1 @@\n-old\n+new\n'
                'diff -ru old/package.json new/package.json\n--- old/package.json\n+++ new/package.json\n'
                '@@ -0,0 +1 @@\n+"postinstall": "run"\n')
        self.assertEqual([item.kind for item in analyze(parse_history(text))], ['hook-added'])

    def test_recursive_directory_only_entry_reports_unreadable(self) -> None:
        text = ('diff -ru old/package.json new/package.json\n--- old/package.json\n+++ new/package.json\n'
                '@@ -0,0 +1 @@\n+"postinstall": "run"\nOnly in new: .hidden.sh\n')
        self.assertEqual([item.kind for item in analyze(parse_history(text))], ['hook-added', 'unreadable-diff'])

    def test_recursive_new_dot_script_is_reported(self) -> None:
        text = ('diff -ruN old/.hidden.sh new/.hidden.sh\n'
                '--- old/.hidden.sh\t1970-01-01 00:00:00.000000000 +0000\n'
                '+++ new/.hidden.sh\t2026-01-01 00:00:00.000000000 +0000\n'
                '@@ -0,0 +1 @@\n+echo hi\n')
        self.assertIn('hidden-file', [item.kind for item in analyze(parse_history(text))])

    def test_recursive_add_then_delete_matches_relative_paths(self) -> None:
        epoch = '1970-01-01 00:00:00.000000000 +0000'
        present = '2026-01-01 00:00:00.000000000 +0000'
        addition = ('diff -ruN old/sub/.hidden.sh new/sub/.hidden.sh\n'
                    f'--- old/sub/.hidden.sh\t{epoch}\n+++ new/sub/.hidden.sh\t{present}\n'
                    '@@ -0,0 +1 @@\n+echo hi\n')
        removal = ('diff -ruN old/sub/.hidden.sh new/sub/.hidden.sh\n'
                   f'--- old/sub/.hidden.sh\t{present}\n+++ new/sub/.hidden.sh\t{epoch}\n'
                   '@@ -1 +0,0 @@\n-echo hi\n')
        items = analyze(parse_history(history(addition) + history(removal, 'b')))
        self.assertEqual([item.kind for item in items], ['hidden-file', 'transient'])
        self.assertEqual(items[0].path, 'sub/.hidden.sh')

    def test_header_looking_hunk_lines_stay_in_hunk(self) -> None:
        text = ('--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n'
                '--- old content\n+++ new content\n')
        files = parse_history(text)[0].files
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].added, [(1, '++ new content')])

    def test_parse_empty_text_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'input is empty'):
            parse_history('  \n')

    def test_parse_no_commit_no_diff_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'no commits or diffs'):
            parse_history('hello')

    def test_parse_text_before_first_commit_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'text before'):
            parse_history('hello\n' + history(''))

    def test_parse_blank_before_first_commit_ok(self) -> None:
        self.assertEqual(len(parse_history(' \n' + history(''))), 1)

    def test_parse_bad_hunk_header_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'bad hunk header'):
            parse_history(block().replace('@@ -1,0 +1,1 @@', '@@ bad'))

    def test_parse_malformed_hunk_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'malformed hunk'):
            parse_history(block(body='bad'))

    def test_parse_crlf_ok(self) -> None:
        self.assertEqual(parse_history(block().replace('\n', '\r\n'))[0].files[0].added[0][0], 1)

    def test_parse_unicode_line_separator_not_a_line_break(self) -> None:
        self.assertEqual(parse_history(block(body='+x\u2028y'))[0].files[0].added[0][1], 'x\u2028y')

    def test_parse_path_from_plus_line(self) -> None:
        self.assertEqual(parse_history(block().replace('+++ b/package.json', '+++ b/other'))[0].files[0].path, 'other')

    def test_parse_path_from_minus_line_for_deleted(self) -> None:
        self.assertEqual(parse_history(block().replace('+++ b/package.json', '+++ /dev/null'))[0].files[0].path, 'package.json')

    def test_parse_path_from_rename_to(self) -> None:
        self.assertEqual(parse_history('diff --git a/x b/y\nrename to y\n')[0].files[0].path, 'y')

    def test_parse_path_from_header_for_empty_new_file(self) -> None:
        self.assertEqual(parse_history('diff --git a/x b/x\nnew file mode 100644\n')[0].files[0].path, 'x')

    def test_parse_quoted_path_unreadable(self) -> None:
        self.assertFalse(parse_history('diff --git a/x b/x\n+++ \"b/x\"\n')[0].files[0].readable)

    def test_parse_diff_cc_unreadable(self) -> None:
        self.assertFalse(parse_history(history('diff --cc x\n'))[0].files[0].readable)

    def test_parse_combined_diff_with_file_headers_remains_unreadable(self) -> None:
        text = 'diff --cc package.json\n--- a/package.json\n+++ b/package.json\n@@@ -1,1 -1,1 +1,1 @@@\n'
        self.assertFalse(parse_history(history(text))[0].files[0].readable)

    def test_parse_new_line_numbers(self) -> None:
        self.assertEqual(parse_history(block(body=' context\n-old\n+new'))[0].files[0].added, [(2, 'new')])

    def test_parse_message_line_starting_with_diff_is_ignored(self) -> None:
        self.assertEqual(len(parse_history(history('    diff --git a/x b/x\n' + block()))[0].files), 1)

    def test_hook_postinstall_added(self) -> None:
        self.assertIn('hook-added', findings('+\"postinstall\": \"run\"'))

    def test_hook_each_listed_key(self) -> None:
        for key in ('preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish'):
            self.assertIn('hook-added', findings('+\"{}\": 1'.format(key)))

    def test_hook_nested_package_json(self) -> None:
        self.assertIn('hook-added', findings('+\"prepare\": 1', 'packages/a/package.json'))

    def test_hook_node_modules_ignored(self) -> None:
        self.assertEqual(findings('+\"install\": 1', 'node_modules/x/package.json'), [])

    def test_hook_other_file_name_ignored(self) -> None:
        self.assertEqual(findings('+\"install\": 1', 'package.json.bak'), [])

    def test_hook_removed_line_not_flagged(self) -> None:
        self.assertEqual(findings('-\"install\": 1'), [])

    def test_hook_context_line_not_flagged(self) -> None:
        self.assertEqual(findings(' \"install\": 1'), [])

    def test_hook_non_hook_script_not_flagged(self) -> None:
        self.assertEqual(findings('+\"test\": \"node test.js\"'), [])

    def test_hook_reports_line_number(self) -> None:
        self.assertEqual(analyze(parse_history(block(body=' context\n+\"install\": 1')))[0].line, 2)

    def test_run_dot_script_with_dot_slash(self) -> None:
        self.assertIn('hidden-run', findings('+\"test\": \"sh ./.run.sh\"'))

    def test_run_bare_dot_script(self) -> None:
        self.assertIn('hidden-run', findings('+\"test\": \"node .run.js\"'))

    def test_run_dot_script_in_subfolder(self) -> None:
        self.assertIn('hidden-run', findings('+\"test\": \"node tools/.run.mjs\"'))

    def test_run_json_quoted_dot_script(self) -> None:
        self.assertIn('hidden-run', findings(r'+"test": "node \"./.run.js\""'))
        self.assertIn('hidden-run', findings(r'+"test": "sh \"tools/.run.sh\""'))
        self.assertNotIn('hidden-run', findings(r'+"test": "node \"./run.js\""'))

    def test_run_non_hook_key_flagged(self) -> None:
        self.assertIn('hidden-run', findings('+\"build\": \"node .run.js\"'))

    def test_run_devnull_with_stderr_redirect(self) -> None:
        self.assertIn('hidden-run', findings('+\"lint\": \"lint >/dev/null 2>&1\"'))

    def test_run_ampersand_devnull(self) -> None:
        self.assertIn('hidden-run', findings('+\"lint\": \"lint &>/dev/null\"'))

    def test_run_devnull_alone_not_flagged(self) -> None:
        self.assertEqual(findings('+\"lint\": \"lint >/dev/null\"'), [])

    def test_run_dot_bin_folder_not_flagged(self) -> None:
        self.assertEqual(findings('+\"test\": \".bin/run.js\"'), [])

    def test_run_normal_script_not_flagged(self) -> None:
        self.assertEqual(findings('+\"test\": \"node run.js\"'), [])

    def test_run_two_reasons_two_findings(self) -> None:
        self.assertEqual(findings('+\"test\": \"node .run.js >/dev/null 2>&1\"').count('hidden-run'), 2)

    def test_file_dot_sh_new_flagged(self) -> None:
        self.assertIn('hidden-file', findings('+x', '.run.sh', 'new file mode 100755\n'))

    def test_file_dot_mjs_new_flagged(self) -> None:
        self.assertIn('hidden-file', findings('+x', '.run.mjs', 'new file mode 100755\n'))

    def test_file_gitignore_not_flagged(self) -> None:
        self.assertEqual(findings('+x', '.gitignore', 'new file mode 100644\n'), [])

    def test_file_npmrc_not_flagged(self) -> None:
        self.assertEqual(findings('+x', '.npmrc', 'new file mode 100644\n'), [])

    def test_file_modified_not_flagged(self) -> None:
        self.assertEqual(findings('+x', '.run.sh'), [])

    def test_file_suffix_only_name_not_flagged(self) -> None:
        self.assertEqual(findings('+x', '.sh', 'new file mode 100644\n'), [])

    def test_file_in_subfolder_flagged(self) -> None:
        self.assertIn('hidden-file', findings('+x', 'tools/.run.js', 'new file mode 100644\n'))

    def test_file_in_node_modules_still_flagged(self) -> None:
        self.assertIn('hidden-file', findings('+x', 'node_modules/.run.js', 'new file mode 100644\n'))

    def test_transient_hook_removed_later(self) -> None:
        self.assertIn('transient', [x.kind for x in analyze(parse_history(history(block()) + history(block(body='-\"postinstall\": \"run\"'), 'b')))])

    def test_transient_file_deleted_later(self) -> None:
        self.assertIn('transient', [x.kind for x in analyze(parse_history(history(block('.x.sh', '+x', 'new file mode 100644\n')) + history(block('.x.sh', '-x', 'deleted file mode 100644\n'), 'b')))])

    def test_transient_first_removing_commit_wins(self) -> None:
        text = history(block()) + history(block(body='-\"postinstall\": \"run\"'), 'b') + history(block(body='-\"postinstall\": \"run\"'), 'c')
        self.assertIn('b' * 40, analyze(parse_history(text))[-1].text)

    def test_transient_trailing_comma_ignored(self) -> None:
        text = history(block(body='+\"install\": 1,')) + history(block(body='-\"install\": 1'), 'b')
        self.assertIn('transient', [x.kind for x in analyze(parse_history(text))])

    def test_transient_not_reported_when_line_readded_with_comma(self) -> None:
        text = history(block(body='+"postinstall": "run"')) + history(
            block(body='-"postinstall": "run"\n+  "postinstall": "run",'), 'b')
        self.assertNotIn('transient', [x.kind for x in analyze(parse_history(text))])

    def test_transient_reported_when_readded_line_is_later_removed(self) -> None:
        text = (history(block(body='+"postinstall": "run"')) + history(
            block(body='-"postinstall": "run"\n+  "postinstall": "run",'), 'b') +
            history(block(body='-"postinstall": "run",'), 'c'))
        original = [x for x in analyze(parse_history(text)) if x.kind == 'transient' and x.commit_index == 0]
        self.assertEqual(len(original), 1)
        self.assertTrue(original[0].text.endswith('in ' + 'c' * 40))

    def test_transient_not_reported_when_kept(self) -> None:
        self.assertNotIn('transient', findings('+\"install\": 1'))

    def test_transient_other_path_not_matched(self) -> None:
        text = history(block()) + history(block('other/package.json', '-\"postinstall\": \"run\"'), 'b')
        self.assertNotIn('transient', [x.kind for x in analyze(parse_history(text))])

    def test_webdriverio_pattern(self) -> None:
        self.assertEqual(run(['samples/pattern.log'])[0], 1)
        self.assertIn('summary: 6 findings in 4 commits', run(['samples/pattern.log'])[1])

    def test_squashed_series_reports_nothing(self) -> None:
        self.assertEqual(run(['samples/squashed.diff']), (0, 'no install-hook signals\n', ''))

    def test_unreadable_diff_reported(self) -> None:
        self.assertEqual(analyze(parse_history(history('diff --cc x\n')))[0].kind, 'unreadable-diff')

    def test_unreadable_diff_is_a_failure(self) -> None:
        commits = parse_history(history('diff --cc x\n'))
        self.assertEqual(render(commits, analyze(commits))[1], 1)

    def test_binary_patches_report_unreadable_and_fail_closed(self) -> None:
        header = 'diff --git a/package.json b/package.json\nindex 1234..5678 100644\n'
        for binary in ('Binary files a/package.json and b/package.json differ\n',
                       'GIT binary patch\nliteral 42\nnot-text\n'):
            with self.subTest(binary=binary):
                code, out, err = run(['-'], history(header + binary).encode())
                self.assertEqual(code, 1)
                self.assertIn('unreadable-diff', out)
                self.assertNotIn('no install-hook signals', out)

    def test_binary_marker_in_hunk_is_an_ordinary_added_line(self) -> None:
        files = parse_history(block(body='+Binary files a and b differ'))[0].files
        self.assertTrue(files[0].readable)
        self.assertEqual(files[0].added[0][1], 'Binary files a and b differ')

    def test_binary_new_hidden_script_still_reports_its_later_deletion(self) -> None:
        added = ('diff --git a/.hide.sh b/.hide.sh\nnew file mode 100644\n'
                 'Binary files /dev/null and b/.hide.sh differ\n')
        deleted = ('diff --git a/.hide.sh b/.hide.sh\ndeleted file mode 100644\n'
                   'Binary files a/.hide.sh and /dev/null differ\n')
        findings = analyze(parse_history(history(added) + history(deleted, 'b')))
        self.assertEqual([item.kind for item in findings],
                         ['hidden-file', 'transient', 'unreadable-diff', 'unreadable-diff'])

    def test_render_clean_one_line(self) -> None:
        self.assertEqual(render([], []), ('no install-hook signals\n', 0))

    def test_render_findings_and_summary(self) -> None:
        commits = parse_history(block())
        self.assertIn('summary: 1 findings in 1 commits\n', render(commits, analyze(commits))[0])

    def test_sort_commit_then_kind_then_path(self) -> None:
        text = history(block('z/package.json') + block('a/package.json')) + history(block(), 'b')
        results = analyze(parse_history(text))
        self.assertEqual([(x.commit_index, x.path) for x in results], [(0, 'a/package.json'), (0, 'z/package.json'), (1, 'package.json')])

    def test_path_with_control_char_escaped(self) -> None:
        self.assertIn('\\x01', analyze(parse_history(block('x\x01/package.json')))[0].text)

    def test_path_cut_to_100(self) -> None:
        self.assertIn('...' , analyze(parse_history(block('x' * 100 + '/package.json')))[0].text)

    def test_render_never_prints_line_content(self) -> None:
        commits = parse_history(block(body='+\"install\": \"secret-content\"'))
        self.assertNotIn('secret-content', render(commits, analyze(commits))[0])

    def test_cli_clean_exit_0(self) -> None:
        self.assertEqual(run(['samples/clean.log']), (0, 'no install-hook signals\n', ''))

    def test_cli_pattern_exit_1(self) -> None:
        self.assertEqual(run(['samples/pattern.log']), (1, PATTERN, ''))

    def test_cli_bad_exit_1(self) -> None:
        self.assertEqual(run(['samples/bad.log']), (1, BAD, ''))

    def test_cli_squashed_exit_0(self) -> None:
        self.assertEqual(run(['samples/squashed.diff']), (0, 'no install-hook signals\n', ''))

    def test_cli_stdin_dash(self) -> None:
        self.assertEqual(run(['-'], block().encode())[0], 1)

    def test_cli_no_args(self) -> None:
        self.assertEqual(run([]), (2, '', 'error: expected one FILE argument\n'))

    def test_cli_two_args(self) -> None:
        self.assertEqual(run(['a', 'b']), (2, '', 'error: expected one FILE argument\n'))

    def test_cli_unknown_option(self) -> None:
        self.assertEqual(run(['--bad']), (2, '', 'error: unknown option\n'))

    def test_cli_missing_file(self) -> None:
        with patch('hook_history_check.cli.read_text', side_effect=InputError('cannot read input')):
            self.assertEqual(run(['missing']), (2, '', 'error: cannot read input\n'))

    def test_cli_empty_stdin_exit_2(self) -> None:
        self.assertEqual(run(['-'])[0], 2)

    def test_cli_empty_stdout_on_error(self) -> None:
        self.assertEqual(run(['-'])[1], '')

PATTERN = '1111111111111111111111111111111111111111: hidden-file: .ci-ab12cd.sh: new file with a dot-name and a script suffix\n1111111111111111111111111111111111111111: transient: hidden-file .ci-ab12cd.sh was removed again in 4444444444444444444444444444444444444444\n2222222222222222222222222222222222222222: hook-added: package.json:6: added "postinstall" line\n2222222222222222222222222222222222222222: hidden-run: package.json:6: added line runs a dot-named local file\n2222222222222222222222222222222222222222: transient: hidden-run package.json:6 was removed again in 3333333333333333333333333333333333333333\n2222222222222222222222222222222222222222: transient: hook-added package.json:6 was removed again in 3333333333333333333333333333333333333333\nsummary: 6 findings in 4 commits\n'
BAD = 'dddddddddddddddddddddddddddddddddddddddd: hook-added: packages/app/package.json:7: added "prepare" line\neeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee: hidden-run: package.json:6: added line runs a dot-named local file\neeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee: hidden-run: package.json:7: added line sends all output to /dev/null\nffffffffffffffffffffffffffffffffffffffff: hidden-file: tools/.run.mjs: new file with a dot-name and a script suffix\n9999999999999999999999999999999999999999: unreadable-diff: some diff content could not be inspected\nsummary: 5 findings in 4 commits\n'
