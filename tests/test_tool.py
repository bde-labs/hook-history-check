import io
import json
import unittest
from unittest.mock import patch
from typing import List, Tuple
from hook_history_check.load import InputError, decode_text, read_text
from hook_history_check.history import Commit, FileDiff, parse_history
from hook_history_check.analyze import _script_values, _shell_command_positions, analyze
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
    def test_unchanged_lifecycle_hook_activated_by_scripts_object(self) -> None:
        for key in ('preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish'):
            body = ' {\n- "scripts": null,\n+ "scripts": {\n  "' + key + '": "run"\n+ }\n }'
            with self.subTest(key=key):
                self.assertIn('hook-added', findings(body))
        nested = ' {\n "config": {\n- "scripts": null,\n+ "scripts": {\n  "postinstall": "run"\n+ }\n }\n }'
        self.assertNotIn('hook-added', findings(nested))
        activated = ' {\n- "custom": {\n+ "scripts": {\n  "postinstall": "run"\n }\n }'
        removed = ' {\n- "scripts": {\n+ "custom": {\n  "postinstall": "run"\n }\n }'
        items = analyze(parse_history(history(block(body=activated)) + history(block(body=removed), 'b')))
        self.assertTrue(any(item.kind == 'transient' and item.commit_index == 0 for item in items))
        for key in ('postinstall', 'dependencies'):
            reformatted = ' {\n  "scripts"\n- : {\n+ :\n+ {\n   "' + key + '": "run"\n  }\n }'
            with self.subTest(reformatted_key=key):
                self.assertNotIn('hook-added', findings(reformatted))

    def test_dot_script_uncertainty_scoped_to_one_pipeline(self) -> None:
        def kinds(command: str) -> List[str]:
            return findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
        # A substitution, interpreter, or pipe in another list item cannot
        # reach a dot filename that is only printed.
        for command in ('echo $(date); echo .hidden.js', 'echo `date`; echo .hidden.js',
                        'echo $(date) && echo .hidden.js', 'echo $(date) || echo .hidden.js',
                        'echo $(date)\necho .hidden.js',
                        'node app.js; printf %s .hidden.js | cat',
                        'node app.js\nprintf %s .hidden.js | cat',
                        'node app.js && printf %s .hidden.js | cat',
                        'node app.js & printf %s .hidden.js | cat',
                        'node app.js 2>&1; printf %s .hidden.js | cat',
                        'node app.js &> log; printf %s .hidden.js | cat',
                        'node < app.js; echo .hidden.js',
                        'echo $(date); echo "<<" .hidden.js', "echo $(date); echo '<<' .hidden.js",
                        'echo $(date); echo \\<< .hidden.js',
                        '{ echo $(date); }; echo .hidden.js',
                        'if true; then node app.js; fi; printf %s .hidden.js | cat',
                        # Arithmetic shifts are not heredocs.
                        'echo $((1 << 2)); echo .hidden.js',
                        'echo "$((1 << 2))"; echo .hidden.js',
                        'echo $(( (1 << 2) + $(date) )); echo .hidden.js',
                        # An esac argument does not close the case.
                        'case x in x) echo esac .hidden.js;; esac; echo $(date)',
                        'case x in x) echo in esac .hidden.js;; esac; echo $(date)',
                        'case x in esac; echo $(date); echo .hidden.js',
                        'case x in\n esac; echo $(date); echo .hidden.js',
                        'case x in # comment\n esac; echo $(date); echo .hidden.js',
                        # A selector word named in or esac is consumed before the in delimiter.
                        'case in in esac; echo $(date); echo .hidden.js',
                        'case in\n in\n esac; echo $(date); echo .hidden.js',
                        'case in in in) echo esac .hidden.js;; esac; echo $(date)',
                        'case "in" in esac; echo $(date); echo .hidden.js',
                        'case \\in in esac; echo $(date); echo .hidden.js',
                        'case esac in esac; echo $(date); echo .hidden.js',
                        'case $(case in in esac) in esac; echo $(date); echo .hidden.js'):
            with self.subTest(separate_items=command):
                self.assertEqual(kinds(command), [])
        # Inside one pipeline or one nested group, the signals still combine.
        for command in ('echo $(date) .hidden.js', 'echo $(cat .hidden.js); true',
                        'f=$(echo .hidden.js); node $f', 'printf %s .hidden.js | node',
                        'cat .hidden.js | $(echo node)', 'printf ". ./.x.sh" | $(echo sh)',
                        'node app.js |& cat .hidden.js', 'node < .hidden.js',
                        'echo "$(echo "a;b") .hidden.js"', '(echo $(date); echo .hidden.js)',
                        '( printf %s .hidden.js; true ) | node',
                        'f=.hidden.js; cat $f | node',
                        'echo $(date); cat <<EOF | node\n.hidden.js\nEOF',
                        "case x in a) echo $(date) .hidden.js;; esac",
                        'printf %s .hidden.js |\n node', 'printf %s .hidden.js |&\n node',
                        'printf %s .hidden.js |\n\n  node', 'printf %s .hidden.js | # stage\n node',
                        'cat .hidden.js |\n $(echo node)',
                        '{ true; cat .hidden.js; } | node', '{ true\ncat .hidden.js\n} | node',
                        'if true; then cat .hidden.js; fi | node',
                        'if true\nthen\ncat .hidden.js\nfi | node',
                        'while true\ndo\ncat .hidden.js\ndone | node',
                        'for f in a; do cat .hidden.js; done | node',
                        'case x in a) cat .hidden.js;; esac | node',
                        'echo $((1 << 2)) .hidden.js $(date)',
                        'case x in x) echo esac .hidden.js $(date);; esac; true'):
            with self.subTest(same_pipeline=command):
                self.assertIn('unreadable-diff', kinds(command))
        # A direct run in a later item is still reported as hidden-run.
        for command in ('echo $(date); node .hidden.js', 'echo `date` && ./.hidden.sh',
                        'node app.js | cat; node .hidden.js'):
            with self.subTest(direct=command):
                self.assertIn('hidden-run', kinds(command))

    def test_dot_script_requires_script_scope_and_execution(self) -> None:
        self.assertNotIn('hidden-run', findings('+{"homepage":"https://example.com/.hidden.js"}'))
        for command in ('echo .hidden.js', 'cat .hidden.js', 'curl https://example.com/.hidden.js'):
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertNotIn('hidden-run', kinds)
        for command in ('node .hidden.js', 'sh tools/.hidden.sh', './.hidden.js',
                        './.payload+1.sh', "node '.payload script.js'", 'sh "./.payload (1)+[2].sh"',
                        'node ./.payload\\ script.mjs', "node '.payload;1.cjs'", 'node ..sh',
                        'node ".payload.j""s"', 'node .payload.j\\s',
                        r"node $'.payload\x2ejs'", r"node $'.payload.\x6as'",
                        "node .payload.j\\\ns", 'node ".payload.j\\\ns"', "no\\\nde .payload.js",
                        r"echo $'\''; node '.payload script.js'", r"echo $'x\''; node .hidden.js",
                        r"echo $'\cM'; node .hidden.js", r"echo $'\c\\'; node .hidden.js #'",
                        "echo $\\\n'\\''; node .hidden.js #'", "node $\\\n'.payload\\x2ejs'",
                        "echo ok\\\n#; node .hidden.js",
                        r"node $'.payload.js\x00foo'", r"node $'.payload.js\0foo'",
                        r"node $'.payload.js\c@foo'", 'node $".payload.js"', 'node $\\\n".payload.js"',
                        './.payload{1}.sh', './a://.hidden.js', 'node ./a://.hidden.js',
                        'node .js,.mjs', './.js,.mjs', 'echo ${x:- #}; node .hidden.js',
                        'echo ${x:-{}; node .hidden.js; echo }',
                        'echo "${x:-" # "}"; node .hidden.js'):
            with self.subTest(direct_command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertIn('hidden-run', kinds)
        for command in ('echo ./.payload+1.sh', "echo '.payload script.js'",
                        'curl https://example.com/.payload+1.js', 'node .sh', 'node ./run.js',
                        'node main.js https://example.com/.hidden.js',
                        'FOO=https://example.com/.hidden.js npm test',
                        'eslint . --ext .js,.ts,.cjs,.mjs', 'eslint . --ext=.js,.ts,.cjs,.mjs',
                        'nodemon -e .js,.cjs,.mjs', 'FOO=.env node app.js',
                        'node $FILE.js', 'node ${FILE}.js', 'node dist/bundle-$VERSION.min.js',
                        'node dist/bundle-${VERSION}.min.js',
                        'node "${u:-https://example.com/.hidden.js}"',
                        'sh -c "curl https://example.com/.hidden.js"',
                        "echo ok \\\n# node .hidden.js",
                        '(true)# node .hidden.js'):
            with self.subTest(safe_command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertNotIn('hidden-run', kinds)
                self.assertNotIn('unreadable-diff', kinds)
        self.assertIn('unreadable-diff', findings('+"test": "node .hidden.js"'))
        self.assertIn('unreadable-diff', findings('+{"scripts":{"test":"unknown .hidden.js"}}'))
        self.assertIn('unreadable-diff', findings('+{"scripts":{"test":"./echo .hidden.js"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"CONFIG=webpack.config.js npm test"}}'))
        self.assertIn('hidden-run', findings('+{"scripts":{"test":"FOO=.other.js node .hidden.js"}}'))
        for malformed in ('+{"scripts":{"test":"node \\".hidden.js\\"\t"}}',
                          '+{"scripts":{"test":"node \\".payload+1.sh\\"\t"}}',
                          '+{"scripts":{"test":"node \\".payload script.js\\"\t"}}',
                          '+{"scripts":{"test":"node ./.payload\\\\ script.mjs\t"}}',
                          '+{"scripts":{"test":"node \\".payload.j\\"\\"s\\"\t"}}',
                          '+{"scripts":{"test":"node $\'.payload\\\\x2ejs\'\t"}}'):
            with self.subTest(malformed=malformed):
                self.assertIn('unreadable-diff', findings(malformed))
        for large_cmd in ('cmd ' + '=.' * 10000 + '.jsx', '=.' * 32000 + '.jsx',
                          'cmd ' + '=$a' * 5000 + '.jsx', 'cmd ' + '=$a' * 5000 + '.js',
                          'cmd ' + '=${a@' * 12000 + 'x.js',
                          'cmd ' + '=${a[' * 2000 + 'x.js' + ']}' * 2000,
                          'cmd ' + '=$a.' * 15000 + '/x.js',
                          'cmd ' + '=$a/' * 15000 + 'x.js',
                          'cmd ' + '{' * 5000 + ',x.js}',
                          'cmd ' + '${a:-x}' * 5000 + 'y' * 10000 + '.js',
                          'cmd ' + '${a:-' * 2000 + 'x' + '}' * 2000 + '.js',
                          'node ' + "${a:-''" * 8 + 'x' * 59000 + '.js' + '}' * 8,
                          'rm -rf dist/{a,b,c,d}/{e,f,g,h}/{1,2,3,4,5}.{ts,d.ts,map}',
                          'rimraf {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}.{ts,map,d.ts}',
                          'cp src/{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}.{js,ts} out/',
                          'cp src/{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{,2}.js out/',
                          'node plain.${u:-js}',
                          'node .${u:-js}',
                          'node .hidden.${u:-js}foo',
                          'a' * 65000 + ' .jsx', 'a' * 65000 + '://example.com/.hidden.js'):
            with self.subTest(large_len=len(large_cmd)):
                self.assertEqual(findings('+{"scripts":{"test":' + json.dumps(large_cmd) + '}}'), [])
        self.assertIn('unreadable-diff', findings('+{"scripts":{"test":"' + '=.' * 100000 + '.jsx\t"}}'))
        unchanged = ' {\n  "scripts"\n- : {\n+ :\n+ {\n   "test": "node .hidden.js"\n  }\n }'
        self.assertNotIn('hidden-run', findings(unchanged))
        activated = ' {\n  "scripts"\n- : null,\n+ : {\n   "test": "node .hidden.js"\n+ }\n }'
        self.assertIn('hidden-run', findings(activated))
        for command in ('echo "$(node .hidden.js)"', 'echo `node .hidden.js`',
                        'echo "$(node ./.payload+1.sh)"', 'echo "$(node \'.payload script.js\')"',
                        'echo "$(node ".payload\\" script.js")"',
                        'echo "$(node ".pay""load script.js")"',
                        'echo "$(node ".payload\nscript.js")"',
                        'echo `node \'.payload script.js\'`',
                        'echo "`node \\".payload script.js\\"`"',
                        'echo "`node \\".payload.j\\\\\\"\\\\\\"s\\"`"',
                        'echo "https://example.com/$(node .payload.js)"',
                        'echo "$\\\n(node .hidden.js)"',
                        'echo "$(node " # .payload.js")"',
                        'node ${u#http://x}./.hidden.js',
                        'node ${u+http://x}./.hidden.js',
                        'node ${u#http://x}.hidden.js',
                        'node ${u:-.hidden.js}', 'node $@.hidden.js', 'node $x.hidden.js',
                        'node ${x}.hidden.js', 'node $1.hidden.js', 'node $a$b.hidden.js',
                        'node ${u:-.payload+1.sh}', 'node "${u:-.payload script.js}"',
                        'node "${u:-".payload script.js"}"',
                        'echo "$(node "${u:-".payload script.js"}")"',
                        "node ${u:+'}a${x'}.hidden.js",
                        'node "${u:+'"'"'}a${x'"'"'}.hidden.js"',
                        'node "${u:+'"'"'"'"'"'}.hidden.js"',
                        'node "${u:+'"'"'a}.hidden.js"',
                        'node ${10:-.hidden.js}',
                        'node ${a[b[0]]:-.hidden.js}',
                        'node ${u:-.}${v:-hidden.js}',
                        'node "${u:-.}${v:-hidden.js}"',
                        'node ${u:-.}${v:-hidden}.js',
                        'node ${u:-dir/.}${v:-hidden.js}',
                        'node .hidden.js$u',
                        'node .hidden.js${u:+x}',
                        'echo "$(node .hidden.js$u)"',
                        'echo "$(node .hidden.js${u:+x})"',
                        'sh < .hidden.sh$u',
                        'node .${u:-hidden.js}',
                        'node ./.${u:-hidden.js}',
                        './.${u:-hidden.sh}',
                        'node ${u:-.}h${v:-idden.js}',
                        'node ${u:-.}hidden.js${w:+x}',
                        'node "${u:+'"'"'}./.hidden.js${w:+'"'"'}"',
                        'node "${u:+'"'"'}${v:-.hidden.js}${w:+'"'"'}"',
                        'echo "$(node "${u:+'"'"'}./.hidden.js${w:+'"'"'}")"',
                        r"echo $'\' ' # '; node .hidden.js",
                        'echo "https://example.com/$(case x in x)./.hidden.js;esac)"',
                        "echo a\r#; node .hidden.js",
                        "echo a\u00a0#; node .hidden.js",
                        "bash -c 'node {.hidden,x}.js'",
                        "bash -c 'node .hidden.{js,ts}'",
                        'node {.hidden,x}.js',
                        'node .hidden.{js,ts}',
                        'node {a,{.hidden,x}}.js',
                        'node {.,x}hidden.{js,ts}',
                        'node ${u}{.hidden,x}.js',
                        'node ${u:-.hidden}{a,b}.js',
                        'node .hidden.{j..k}s',
                        'node .hidden.j{r..t}',
                        'node .{a..c}.js',
                        'node {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}/.hidden.js',
                        'node {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}{/.hidden.js,/ok.js}',
                        'node {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}{/,x}.hidden.js',
                        "echo $\\\n'\\' ' # '; node .hidden.js",
                        'echo ${u:-$(case x in a) echo esac; b) node .hidden.js;; esac)}',
                        "echo ${u:-$(case x in a) echo 'esac'; b) node .hidden.js;; esac)}",
                        'echo ${u:-$(case x in esac)}${v:-.hidden.js}',
                        'node .payload\r.js',
                        'node .hidden.${u:-js}',
                        'node .hidden.j${u:-s}',
                        'node .hidden.${u:-j}s',
                        r'node ${u:-.hidden.j\s}',
                        r"node ${arr[$'\'']:-.hidden.js}",
                        'node .hidden$(true).js',
                        './.hidden$(true).sh',
                        'node .hidden.$(true)js',
                        'node ".hidden$(true /).js"',
                        'node .hidden`true /`.js',
                        './.hidden`true /`.sh',
                        "true <<EOF\n'\nEOF\necho ' # '; node .hidden.js",
                        "true <<EOF\n'\nEOF\necho ' # '; ./.hidden.sh",
                        "sh <<EOF\nnode .hidden.js\nEOF",
                        'env node ${PWD:=http://x}/.hidden.js',
                        'node -r ${PWD:=http://x}/.hidden.js main.js',
                        'BASH_ENV=${PWD:=http://x}/.hidden.sh bash -c true',
                        'a=""; node ${a=http://x}.hidden.js',
                        'a=""; ${a=http://x}.hidden.sh',
                        'node {x=http://a,.hidden}.js',
                        r'u=http://a; node ${u/http:\/\/a/.hidden.js}',
                        r'u=http://a; ${u/http:\/\/a/.hidden.sh}',
                        'node .hidden.${a:-${b:-js}}',
                        'node .hidden.${a:-${b:-j}}s',
                        'node ${a:-${b:-.hidden}}.js',
                        'node ${a:-${b:-.}}hidden.js',
                        '${a:-${b:-.hidden}}.sh',
                        'node {.hidden,ok}.${u:-js}',
                        'node {.hidden,ok}.j${u:-s}',
                        'node {.hidden,ok}${u:-.js}',
                        'node {.hidden,ok}{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}{.js,.txt}{,}',
                        'node {.hidden,ok}{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}.js${u}',
                        'node {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}{x/{.hidden,ok},y}1.js',
                        'node .hidden${u:-$(case "" in esac; true /)}.js',
                        'node .hidden${u:-$(case x\nin esac; true /)}.js',
                        'node .hidden${u:-$( (case x in a) true;; esac); true } )}.js',
                        "BASH_ENV='./dir http://x/.hidden.sh' bash -c true",
                        'sh -c \'node "$1"\' _ \'./dir http://x/.hidden.js\'',
                        'sh -c "node \'./dir http://x/.hidden.sh\'"',
                        'node ${a:-${b:-.hidden.js}}', 'node ${u:-.}hidden.js',
                        "node ${u:+'{'}.hidden.js", 'node ${u:+"{"}.hidden.js',
                        "${u:+'{'}.hidden.sh", "node ${u:+'${'}.hidden.js",
                        '${u:-.hidden.sh}', '$x.hidden.sh',
                        'FOO=$x.hidden.js npm test', 'FOO=./a://.hidden.js npm test',
                        'echo "$(node ./a://.hidden.js)"', 'sh -c "node ./a://.hidden.js"',
                        'echo "$(node ./a_b://.hidden.js)"', 'sh -c "node ./a_b://.hidden.js"',
                        'sh < ./a_b://.hidden.js', 'BASH_ENV=./a_b://.hidden.sh bash -c true',
                        'sh -c "node ./a=http://x/.hidden.js"',
                        'eslint . --ext .js,.hidden.js', 'eslint . --ext=.js,.hidden.js',
                        'echo $(true)#; node .hidden.js', 'echo "$(true)"#; node .hidden.js',
                        'echo <(true)#; node .hidden.js', 'echo $((1+1))#; node .hidden.js',
                        'echo `echo hi # comment`; node .hidden.js',
                        'echo "$(case x in x) echo " #";; esac)"; node .hidden.js',
                        r'''echo "`echo \"'\"`"; echo ' # '; node .hidden.js''',
                        'node {--title=http://a,./.hidden.js}',
                        'env {X=http://a,BASH_ENV=./.hidden.sh} bash -c true',
                        r'''sh -c 'sh -c "sh -c \".payload.j\\s\""' ''',
                        r'''echo "$(sh -c 'eval "node .payload.j\s"')"''',
                        r'''echo "$(echo https://example.com/a$'\x20.payload.js')"''',
                        r'''sh -c "curl https://example.com/a$'\n.payload.js'"''',
                        r'''echo "$(curl https://example.com/a$'\n'node $'\x2epayload.js')"''',
                        "node $'.payload.js'", "node $'.payload script.js'",
                        r"node $'\x2epayload.js'", "FOO=$'.payload.js' echo ok",
                        r"echo $'\c''; node .hidden.js",
                        'sh < .hidden.sh', 'sh < ./.payload+1.sh', "sh < '.payload script.sh'",
                        "s\\\nh < .hidden.sh",
                        'node < .hidden.js', 'sh<.hidden.sh', 'node<.hidden.js',
                        'cat .hidden.sh | sh', 'cat ./.payload+1.sh | sh',
                        "sh -c 'node .hidden.js; echo ok'", "sh -c 'node ./.payload+1.sh'",
                        "sh -c 'node \".payload script.js\"'", "sh -c 'node \".payload.\"js'",
                        "eval 'node .hidden.js; echo ok'",
                        'cat <(node .hidden.js)', 'cat >(node .hidden.js)', 'cat <(node ./.payload+1.sh)',
                        'bash --rcfile=.hidden.sh -i', 'bash --rcfile=./.payload+1.sh -i',
                        'BASH_ENV=./.hidden.sh bash -c true', "BASH_ENV='./.payload script.sh' bash -c true",
                        "NODE_OPTIONS='--require=./.hidden.js' node main.js",
                        "NODE_OPTIONS='--require=./.payload+1.js' node main.js",
                        '''sh -c 'node "./.hidden.js"' ''', '''eval 'node "./.hidden.js"' '''):
            with self.subTest(uncertain_command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})

    def test_shell_command_parser_is_bounded_and_fails_closed(self) -> None:
        self.assertIsNone(_shell_command_positions('x' * 65537))
        self.assertIsNone(_shell_command_positions('x ' * 4097))
        self.assertIsNone(_shell_command_positions("echo 'unterminated"))
        many_evals = "eval 'exec >/dev/null'; " * 100
        self.assertIn('unreadable-diff', findings('+{"scripts":{"test":' + json.dumps(many_evals) + '}}'))
        self.assertEqual(_shell_command_positions("grep sh -c 'cmd >/dev/null 2>/dev/null'"), ([], []))
        self.assertIsNone(_shell_command_positions("unknown sh -c 'cmd >/dev/null 2>/dev/null'"))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":' + json.dumps("env printf '%s' -S 'a > b'") + '}}'))
        for command in (r'''env -S 'sh -c "cmd >/dev/null 2>/dev/null"' ''',
                        r'''env -S'sh -c "cmd >/dev/null 2>/dev/null"' ''',
                        r'''env --split-string='sh -c "cmd >/dev/null 2>/dev/null"' ''',
                        r"sh -c 'cmd >/dev/nu\ll 2>/dev/nu\ll'",
                        "busybox ash -c 'cmd >/dev/null 2>/dev/null'",
                        r'''sed -n '1e sh -c "cmd >/dev/null 2>/dev/null"' input''',
                        r'''sh -c 'cmd > /dev/nu""ll 2>/dev/nu""ll' '''):
            with self.subTest(command=command):
                self.assertIn('unreadable-diff', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))

    def test_dependencies_lifecycle_inside_scripts(self) -> None:
        text = ' {\n   "scripts": {\n+    "dependencies": "node payload.js"\n   }\n }'
        self.assertIn('hook-added', findings(text))
        self.assertIn('hook-added', findings('+{"scripts":{"dependencies":"node payload.js"}}'))
        self.assertIn('hook-added', findings(r'+{"scripts":{"\u0064ependencies":"node payload.js"}}'))
        activated = ' {\n  "scripts"\n- : null,\n+ : {\n   "dependencies": "run"\n+ }\n }'
        self.assertIn('hook-added', findings(activated))

    def test_pre_and_postdependencies_lifecycle(self) -> None:
        for key in ('predependencies', 'postdependencies'):
            with self.subTest(key=key):
                self.assertIn('unreadable-diff', findings(' {\n  "scripts": {\n+  "' + key + '"'))
                self.assertNotIn('unreadable-diff', findings(' {\n  "description":\n+ "' + key + '"'))
                self.assertNotIn('unreadable-diff', findings(' {\n  "files": [\n+ "' + key + '"'))
                changed_value = ' {\n- "custom": {\n+ "scripts": {\n  "' + key + '":\n- "old"\n+ "new"\n }\n }'
                self.assertEqual(findings(changed_value).count('hook-added'), 1)
                reformatted_change = ' {\n- "scripts": {\n+ "scripts":\n+ {\n  "' + key + '":\n- "old"\n+ "payload"\n }\n }'
                self.assertIn('hook-added', findings(reformatted_change))
                self.assertIn('hook-added', findings('+{"scripts":{"' + key + '":"node payload.js"}}'))
                self.assertIn('hook-added', findings(' {\n  "scripts": {\n+  "' + key + '": "run"\n  }\n }'))
                activated = ' {\n  "scripts"\n- : null,\n+ : {\n   "' + key + '": "run"\n+ }\n }'
                self.assertEqual(findings(activated).count('hook-added'), 1)
                changed_colon = ' {\n- "custom": {\n+ "scripts": {\n   "' + key + '"\n- :\n+ :\n   "run"\n  }\n }'
                self.assertIn('hook-added', findings(changed_colon))
                for value in ('null', 'false', '23', '{}', '[]'):
                    not_script = ' {\n- "custom": {\n+ "scripts": {\n  "' + key + '": ' + value + '\n }\n }'
                    self.assertNotIn('hook-added', findings(not_script))
                renamed = ' {\n-  "custom": {\n+  "scripts": {\n   "' + key + '": "run"\n  }\n }'
                reversed_rename = ' {\n-  "scripts": {\n+  "custom": {\n   "' + key + '": "run"\n  }\n }'
                changes = analyze(parse_history(history(block(body=renamed)) + history(block(body=reversed_rename), 'b')))
                self.assertEqual([item.line for item in changes if item.kind == 'hook-added'], [2])
                self.assertIn('transient', [item.kind for item in changes])
                self.assertTrue(set(findings('+"' + key + '": "run"')) & {'hook-added', 'unreadable-diff'})
                self.assertNotIn('hook-added', findings('+{"config":{"scripts":{"' + key + '":"run"}}}'))
                add = block(body=' {\n  "scripts": {\n+  "' + key + '": "run"\n  }\n }')
                remove = block(body=' {\n  "scripts": {\n-  "' + key + '": "run"\n  }\n }')
                self.assertIn('transient', [f.kind for f in analyze(parse_history(history(add) + history(remove, 'b')))])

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

    def test_escaped_dependencies_key_retained_without_transient(self) -> None:
        for key in ('dependencies', 'predependencies', 'postdependencies'):
            with self.subTest(key=key):
                escaped = key.replace('d', r'\u0064', 1)
                add = block(body=' {\n  "scripts": {\n+  "' + escaped + '": "run"\n  }\n }')
                change = block(body=' {\n  "scripts": {\n-  "' + escaped + '": "run"\n+  "' + key + '": "run"\n  }\n }')
                results = analyze(parse_history(history(add) + history(change, 'b')))
                self.assertIn('hook-added', [f.kind for f in results])
                self.assertNotIn('transient', [f.kind for f in results])
                remove = block(body=' {\n  "scripts": {\n-  "' + escaped + '": "run"\n  }\n }')
                results = analyze(parse_history(history(add) + history(remove, 'b')))
                self.assertIn('transient', [f.kind for f in results])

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
        self.assertEqual(parse_history('diff --git a/x b/y\nsimilarity index 100%\nrename from x\nrename to y\n')[0].files[0].path, 'y')

    def test_parse_path_from_header_for_empty_new_file(self) -> None:
        self.assertEqual(parse_history('diff --git a/x b/x\nnew file mode 100644\nindex 0000000..e69de29\n')[0].files[0].path, 'x')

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
        self.assertIn('hidden-run', findings('+{"scripts":{"test":"sh ./.run.sh"}}'))

    def test_run_bare_dot_script(self) -> None:
        self.assertIn('hidden-run', findings('+{"scripts":{"test":"node .run.js"}}'))

    def test_run_dot_script_in_subfolder(self) -> None:
        self.assertIn('hidden-run', findings('+{"scripts":{"test":"node tools/.run.mjs"}}'))

    def test_run_json_quoted_dot_script(self) -> None:
        self.assertIn('hidden-run', findings(r'+{"scripts":{"test":"node \"./.run.js\""}}'))
        self.assertIn('hidden-run', findings(r'+{"scripts":{"test":"sh \"tools/.run.sh\""}}'))
        self.assertNotIn('hidden-run', findings(r'+{"scripts":{"test":"node \"./run.js\""}}'))

    def test_run_non_hook_key_flagged(self) -> None:
        self.assertIn('hidden-run', findings('+{"scripts":{"build":"node .run.js"}}'))

    def test_run_devnull_with_stderr_redirect(self) -> None:
        self.assertIn('hidden-run', findings('+{"scripts":{"lint":"lint >/dev/null 2>&1"}}'))
        self.assertIn('unreadable-diff', findings('+\"lint\": \"lint >/dev/null 2>&1\"'))

    def test_run_ampersand_devnull(self) -> None:
        self.assertIn('unreadable-diff', findings('+{"scripts":{"lint":"lint &>/dev/null"}}'))
        self.assertIn('unreadable-diff', findings('+\"lint\": \"lint &>/dev/null\"'))

    def test_quoted_redirect_examples_do_not_hide_execution(self) -> None:
        for command in ("printf 'cmd >/dev/null 2>&1'", 'echo ">/dev/null 2>&1"', "echo '&>/dev/null'", 'printf "&>/dev/null"'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertNotIn('hidden-run', kinds)
        for command in ('cmd >/dev/null 2>&1',):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertIn('hidden-run', kinds)
        self.assertIn('unreadable-diff', findings('+{"scripts":{"test":"cmd &>/dev/null"}}'))
        for command in ('cmd &>/dev/null 1>$TARGET', 'cmd &>/dev/null 2>&$FD', 'cmd &>/dev/null 1>&3', 'cmd >/dev/null 2>&1 1>&3'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in ('cmd >/dev/null 2>&1 1>/dev/stdout', 'cmd &>/dev/null 1>/dev/stdout', 'cmd >/dev/null 2>&1 1>/dev/fd/1', 'cmd &>/dev/null 1>/proc/self/fd/3'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in ('(cmd &>/dev/null)', 'cmd &>/dev/null; cat <<EOF\nhi\nEOF'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in ("sh -c 'printf hi' &>/dev/null", 'bash script.sh &>/dev/null', 'printf bash &>/dev/null', "eval 'printf hi' &>/dev/null", '(cmd >/tmp/../dev/null 2>&1)', '{ cmd 2>&1; } >/tmp/../dev/null', 'bash script.sh 3>/dev/null &>/dev/fd/3', '(cmd 3>/dev/null &>/dev/fd/3)', 'bash script.sh &>/tmp/../dev/null'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in ('(printf marker 3>/dev/null &>>/dev/fd/3)', 'printf marker 3>/dev/null &>>/dev/fd/3', '(printf marker >//dev/null 2>&1)', 'bash -c "printf marker" &>//dev/null'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        command = "cat <<'EOF'\ncmd &>$TARGET\nEOF"
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))
        command = "cat <<'EOF'\nEOF\ncmd &>/dev/null\nEOF"
        self.assertTrue(set(findings('+{"scripts":{"test":' + json.dumps(command) + '}}')) & {'hidden-run', 'unreadable-diff'})
        command = "exec >/dev/null; python3 -c 'import sys; sys.stderr.write(\"visible\")' &>/dev/stdout; wait"
        kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
        self.assertIn('unreadable-diff', kinds)
        self.assertNotIn('hidden-run', kinds)
        for target in ('/dev/fd/01', '/proc/self/fd/01'):
            command = 'printf x >/dev/null 2>' + target
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertNotIn('hidden-run', kinds)
            self.assertIn('unreadable-diff', kinds)
        for target in ('/dev/stdin', '/dev/fd/0', '/proc/self/fd/0'):
            command = 'exec 0</dev/null; ls /nonexistent 1>' + target + ' 2>&1'
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
            command = 'printf x >/dev/null 2>&1 1>' + target
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertIn('unreadable-diff', kinds)
        command = 'printf x >/dev/null 2>&1; echo &>out'
        self.assertIn('hidden-run', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))
        command = 'printf x 3</dev/null 0</dev/fd/3 1>/dev/stdin 2>&1'
        self.assertTrue(set(findings('+{"scripts":{"test":' + json.dumps(command) + '}}')) & {'hidden-run', 'unreadable-diff'})
        command = 'printf visible 3>&1 >/dev/null 2>&1 &>>/dev/fd/3'
        kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
        self.assertNotIn('hidden-run', kinds)
        self.assertIn('unreadable-diff', kinds)
        command = 'printf x 1</dev/null 2</dev/null'
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))

    def test_equivalent_null_paths(self) -> None:
        for path in ('/dev//null', '/dev/./null', '/dev/././null', '/dev///null', '/./dev/null', '/.//dev/null'):
            with self.subTest(path=path):
                command = 'printf x >' + path + ' 2>&1'
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertIn('hidden-run', kinds)
                command = "sh -c 'printf x >" + path + " 2>&1'"
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
                command = 'echo ">' + path + ' 2>&1"'
                self.assertNotIn('hidden-run', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))
        for command in ('printf x >/dev//null 2>/dev/./stdout', 'printf x >/dev/./null 2>/dev//fd/1'):
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        command = 'printf x >/dev/' + '/' * 10000 + 'not-null 2>&1'
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))
        command = 'printf x >/dev/null/../null 2>&1'
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":' + json.dumps(command) + '}}'))
        for command in ('printf x >/dev/null 2>&1 1>/dev/../dev/null', 'printf x >/dev/null 2>/dev/stdout/'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertNotIn('hidden-run', kinds)
                self.assertIn('unreadable-diff', kinds)
        for command in ('printf x >/dev/null 2>&1 1>//dev/stdout', 'printf x >/dev/null 2>&1 1>/tmp/../dev/stdout', 'printf x >/dev/null 2>&1 1>//dev/fd/1', 'printf x >//dev/null 2>&1'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertIn('unreadable-diff', kinds)

    def test_run_separate_devnull_redirects(self) -> None:
        for command in ('cmd &>>/dev/null', 'cmd >&/dev/null'):
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in ('cmd >/dev/null 2>/dev/null', 'cmd 2>/dev/null >/dev/null',
                        'cmd 1>/dev/null 2>/dev/null', 'cmd >/dev/null 2>>/dev/null',
                        'cmd >>/dev/null 2>/dev/null', 'cmd2>/dev/null 2>/dev/null',
                        r'cmd >\"/dev/null\" 2>\"/dev/null\"',
                        'cmd >/dev/null 2>/dev/null 1>&2', 'cmd 3>/dev/null 1>&3 2>&3',
                        'cmd 03>/dev/null 1>&03 2>&1'):
            with self.subTest(command=command):
                self.assertIn('hidden-run', findings('+{"scripts":{"test": "' + command + '"}}'))

    def test_inherited_and_quoted_descriptor_redirects(self) -> None:
        for command in ('>/dev/null exec; cmd 2>/dev/null', "'exec' >/dev/null; cmd 2>/dev/null"):
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        kinds = findings('+{"scripts":{"test":"command exec >/dev/null; cmd 2>/dev/null"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        kinds = findings('+{"scripts":{"test":"exec >/dev/null 2>/dev/null; exec npm install"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in ('exec >/dev/null; cmd 2>/dev/null', r'cmd 2>/dev/null 1>&\"2\"'):
            kinds = findings('+{"scripts":{"test": "' + command + '"}}')
            self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})

    def test_only_stderr_or_similar_path_is_not_both_streams(self) -> None:
        for command in ('cmd 2>/dev/null', 'cmd >/dev/nullify 2>/dev/null',
                        'cmd1 >/dev/null && cmd2 2>/dev/null',
                        'cmd >/dev/null & cmd2 2>/dev/null', "echo '>/dev/null 2>/dev/null'",
                        "cmd >'$log' 2>/dev/null",
                        'cmd >/dev/null 2>/dev/null >out', 'cmd 2>/dev/null 1>&2 1<&0',
                        r'cmd >/dev/null\ncmd2 2>/dev/null', 'echo hi # >/dev/null 2>/dev/null',
                        'echo ok;# >/dev/null 2>/dev/null', 'cmd >/dev/null 2>/dev/null 2<input'):
            with self.subTest(command=command):
                self.assertNotIn('hidden-run', findings('+{"scripts":{"test": "' + command + '"}}'))

    def test_definite_redirect_after_unknown_is_not_downgraded(self) -> None:
        command = r'cmd >\"$log\" 2>/dev/null; bad >/dev/null 2>/dev/null'
        self.assertIn('hidden-run', findings('+{"scripts":{"test": "' + command + '"}}'))
        command = 'cmd >/dev/null 2>/dev/null; { echo hi >/dev/null; }'
        self.assertIn('hidden-run', findings('+{"scripts":{"test": "' + command + '"}}'))
        command = 'cmd 2>/dev/null 1>/dev/null; echo $(date)'
        self.assertIn('hidden-run', findings('+{"scripts":{"test": "' + command + '"}}'))

    def test_complex_shell_redirect_scope_is_unreadable(self) -> None:
        self.assertIn('hidden-run', findings('+{"scripts":{"test":"X=\'a b\' exec >/dev/null 2>/dev/null; echo hi"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"echo \'trap\'; cat /dev/null"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"echo \'trap\'; (cat /dev/null)"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"echo { eval \'cmd >/dev/null 2>/dev/null\'"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"echo \'example <>/dev/null\'"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"cat sh -c \'echo >/dev/null 2>/dev/null\'"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"cat <>/dev/null"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"xargs echo sh -c \'cmd >/dev/null 2>/dev/null\'"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"grep sh -c \'cmd >/dev/null 2>/dev/null\'"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"echo 1<>/dev/null"}}'))
        self.assertNotIn('unreadable-diff', findings('+{"scripts":{"test":"echo \'eval\'; exec >/dev/null 2>/dev/null; exec >/dev/tty 2>/dev/tty"}}'))
        self.assertIn('hidden-run', findings('+{"scripts":{"test":"echo \'example <>/dev/null\'; cmd >/dev/null 2>/dev/null"}}'))
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":">/dev/null 2>/dev/null; echo visible"}}'))
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":"echo visible; >/dev/null 2>/dev/null"}}'))
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":"X=1 >/dev/null 2>/dev/null; echo hi"}}'))
        self.assertNotIn('hidden-run', findings('+{"scripts":{"test":"exec >/dev/null; if false; then exec 2>/dev/null; fi; exec >out 2>err"}}'))
        for command in ('(cmd >/dev/null) 2>/dev/null',
                        r'echo \"$(cmd >/dev/null 2>/dev/null)\"',
                        r'echo \"hello # $(cmd >/dev/null 2>/dev/null)\"',
                        "echo $(sh -c 'cmd >/dev/null 2>/dev/null')",
                        '(cmd 2>&1) >/dev/null', '`cmd >/dev/null 2>/dev/null`',
                        "sh -c 'cmd >/dev/null 2>/dev/null'",
                        "sh -ce 'cmd >/dev/null 2>/dev/null'",
                        "sh -e -c 'cmd >/dev/null 2>/dev/null'",
                        "bash -o pipefail -c 'cmd >/dev/null 2>/dev/null'",
                        "'sh' -c 'cmd >/dev/null 2>/dev/null'",
                        "nice sh -c 'cmd >/dev/null 2>/dev/null'",
                        "nohup sh -c 'cmd >/dev/null 2>/dev/null'",
                        "sudo sh -c 'cmd >/dev/null 2>/dev/null'",
                        "busybox sh -c 'cmd >/dev/null 2>/dev/null'",
                        "setsid sh -c 'cmd >/dev/null 2>/dev/null'",
                        "cmd 1<>/dev/null 2<>/dev/null",
                        "cmd 01<>/dev/null 02<>/dev/null",
                        "timeout 5 sh -c 'cmd >/dev/null 2>/dev/null'",
                        "bash --noprofile -c 'cmd >/dev/null 2>/dev/null'",
                        "/bin/sh -c 'cmd >/dev/null 2>/dev/null'",
                        "env sh -c 'cmd >/dev/null 2>/dev/null'",
                        "command sh -c 'cmd >/dev/null 2>/dev/null'",
                        "time sh -c 'cmd >/dev/null 2>/dev/null'",
                        "env -u X sh -c 'cmd >/dev/null 2>/dev/null'",
                        "eval 'cmd >/dev/null 2>/dev/null'",
                        r"eval \"trap 'npm install' EXIT\"; exec >/dev/null 2>/dev/null",
                        "command eval 'cmd >/dev/null 2>/dev/null'",
                        "command -- eval 'cmd >/dev/null 2>/dev/null'",
                        r"command -- eval 'trap \"echo secret\" DEBUG'; exec >/dev/null 2>/dev/null; exec >/dev/tty 2>/dev/tty",
                        r"time eval 'trap \"echo secret\" DEBUG'; exec >/dev/null 2>/dev/null; exec >/dev/tty 2>/dev/tty",
                        "builtin eval 'cmd >/dev/null 2>/dev/null'",
                        "'eval' 'cmd >/dev/null 2>/dev/null'",
                        "X=1 eval 'cmd >/dev/null 2>/dev/null'",
                        "if true; then sh -c 'cmd >/dev/null 2>/dev/null'; fi",
                        "command -p eval 'cmd >/dev/null 2>/dev/null'",
                        r"echo $(date)\neval 'cmd >/dev/null 2>/dev/null'",
                        "eval 'cmd 2>/dev/null' >/dev/null",
                        "exec >/dev/null; eval 'cmd 2>/dev/null'",
                        "eval 'exec >/dev/null'; cmd 2>/dev/null",
                        "eval 'exec >/dev/null'; cmd 2>&1",
                        "eval 'exec >/dev/null'; eval 'exec 2>/dev/null'; cmd",
                        "eval 'exec >/dev/null'; eval 'echo hi 2>/dev/null'",
                        "eval 'exec >/dev/null'; false && exec >out; cmd 2>/dev/null",
                        "trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "time trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "time -p trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "command -- trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "trap 'npm install' DEBUG; exec >/dev/null 2>/dev/null; exec >/dev/tty 2>/dev/tty",
                        "trap 'npm install; echo done >/dev/tty' EXIT; exec >/dev/null 2>/dev/null",
                        r"tr\\ap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "{ tr'ap' 'npm install >/dev/null 2>/dev/null' EXIT; }",
                        "foo() { tr'ap' 'npm install >/dev/null 2>/dev/null' EXIT; }; foo",
                        "( { tr'ap' 'npm install >/dev/null 2>/dev/null' EXIT; } )",
                        "command trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "builtin trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "X=1 trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        ">/tmp/log trap 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        r'trap \"$action\" EXIT; exec >/dev/null 2>/dev/null; exec >/dev/tty 2>/dev/tty',
                        "'trap' 'npm install' EXIT; exec >/dev/null 2>/dev/null",
                        "{ trap 'npm install' EXIT; }; exec >/dev/null 2>/dev/null",
                        "trap 'npm install 2>/dev/null' EXIT; exec >/dev/null 2>/dev/null; exec 2>/dev/tty",
                        "trap -- 'npm install 2>/dev/null' EXIT; exec >/dev/null 2>/dev/null; exec 2>/dev/tty",
                        "if true; then trap 'npm install' EXIT; fi; exec >/dev/null 2>/dev/null",
                        "if trap 'npm install' EXIT; then :; fi; exec >/dev/null 2>/dev/null",
                        "exec>/dev/null; eval 'cmd 2>/dev/null'",
                        "{ exec >/dev/null; }; cmd 2>/dev/null",
                        "{ cmd 2>&1; } 3>report 1>/dev/null",
                        "{ { echo ok >report; }; cmd 2>/dev/null; } >/dev/null",
                        "exec >/dev/null; { cmd 2>/dev/null; } >out",
                        "exec >/dev/null; false && exec >out; eval 'cmd 2>/dev/null'",
                        "exec >/dev/null; if false; then :; exec >out; fi; eval 'cmd 2>/dev/null'",
                        "if true; then exec >/dev/null; fi; cmd 2>/dev/null",
                        "if exec >/dev/null; then exec 2>/dev/null; fi; echo hi",
                        "while exec >/dev/null; do exec 2>/dev/null; break; done; echo hi",
                        "exec >/dev/null; exec >out | cat; eval 'cmd 2>/dev/null'",
                        "exec >/dev/null; eval 'exec 3>&1; cmd 2>&3'",
                        "exec >/dev/null; eval '(cmd 2>&1; cmd >out)'",
                        r"x=/dev/null; eval 'cmd >/dev/null' 2>\"$x\"",
                        "eval 'cmd >/dev/null 2>& 1'",
                        "eval 'cmd >/dev/null 2>&01'",
                        "eval 'cmd 2>/dev/null >&2'",
                        "eval 'cmd 3>/dev/null 1>&3 2>&3'",
                        r"eval 'cmd >/dev/null 2>&\\1'",
                        r"eval 'cmd >/dev/null 2>&\"1\"'",
                        "echo $(date); eval 'cmd 2>&1' >/dev/null",
                        r'x=$(printf /dev/null); cmd >\"$x\" 2>&1',
                        r'x=/dev/null; cmd >\"$x\" 2>/dev/null',
                        "x=/dev/null; exec >''$x''; cmd 2>/dev/null",
                        r'x=$(printf null); cmd >/dev/$x 2>&1; cat /dev/null',
                        r"CMD='cmd >/dev/null 2>/dev/null'; eval \"$CMD\"",
                        "eval 'cmd >/dev/null 2>/dev/null' # don't log",
                        r'(cmd >/dev/nu\\ll) 2>/dev/null',
                        "(cmd >'/dev/null') 2>/dev/null",
                        "exec sh -c 'cmd >/dev/null 2>/dev/null'",
                        "X=1 sh -c 'cmd >/dev/null 2>/dev/null'",
                        "sh -c 'echo ok'; sh -c 'cmd >/dev/null 2>/dev/null'",
                        "sh -c -- 'cmd >/dev/null 2>/dev/null'",
                        "sh -c 2>/dev/null 'cmd >/dev/null'",
                        "sh -c 'cmd >$1 2>&1' _ /dev/null",
                        "sh -c 'cmd 2>&1' >/dev/null",
                        "sh -c 'cmd >out 2>err' >/dev/null 2>/dev/null",
                        r"CMD='cmd >/dev/null 2>/dev/null'; sh -c \"$CMD\"",
                        r"sh -c 'eval \"$1\"' _ 'cmd >/dev/null 2>/dev/null'",
                        r'cat <<EOF\nexample >/dev/null 2>/dev/null\nEOF'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test": "' + command + '"}}')
                self.assertIn('unreadable-diff', kinds)
                self.assertNotIn('hidden-run', kinds)

    def test_heredoc_after_exec_has_unknown_scope(self) -> None:
        command = r'exec >/dev/null; cat <<EOF\nhello 2>/dev/null\nEOF'
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertIn('unreadable-diff', kinds)
        self.assertNotIn('hidden-run', kinds)
        command = r'exec 3>/dev/null; cat <<EOF\nhello >/dev/null 2>&1\nEOF'
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertIn('unreadable-diff', kinds)
        self.assertNotIn('hidden-run', kinds)

    def test_nested_command_after_exec_has_unknown_scope(self) -> None:
        command = 'exec >/dev/null; echo $(cmd 2>/dev/null)'
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertIn('unreadable-diff', kinds)
        self.assertNotIn('hidden-run', kinds)

    def test_eval_multiple_arguments_with_redirects_is_not_clean(self) -> None:
        kinds = findings('+{"scripts":{"test":"{ cmd 2>&1; } &>/dev/null"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        command = "eval 'cat /dev/null' '>/dev/null 2>&1'"
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})

        command = "eval 'cmd >&/dev/null'"
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})

    def test_long_descriptor_does_not_crash(self) -> None:
        command = 'exec ' + '9' * 5000 + ">/dev/null; eval 'cmd 2>/dev/null'"
        findings('+{"scripts":{"test": "' + command + '"}}')
        command = r"eval 'cmd >&\"/dev/null\"'"
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        command = r"eval 'sh -c \"cmd >/dev/null 2>&1\"'"
        kinds = findings('+{"scripts":{"test": "' + command + '"}}')
        self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})

    def test_redirect_examples_in_non_script_metadata_are_ignored(self) -> None:
        kinds = findings('+{"description":"Use >/dev/null 2>/dev/null to suppress output"}')
        self.assertNotIn('hidden-run', kinds)
        self.assertNotIn('unreadable-diff', kinds)
        for redirect in ('>/dev/null 2>&1', '&>/dev/null'):
            body = ' {\n+ "description": ' + json.dumps('Use ' + redirect) + '\n }'
            kinds = findings(body)
            self.assertNotIn('hidden-run', kinds)
            self.assertNotIn('unreadable-diff', kinds)

    def test_echo_of_shell_name_is_not_nested_execution(self) -> None:
        kinds = findings('+{"scripts":{"test":"echo hi >/dev/null; { echo done; }"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"{ echo hi >report; }; cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"echo sh -c /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        for command in ("exec 3>/dev/null; eval 'cmd 2>/dev/null'",
                        "exec >/dev/null; exec >out; eval 'cmd 2>/dev/null'",
                        "exec >/dev/null; cmd 2>/dev/null | tee /tmp/out"):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":"' + command + '"}}')
                self.assertNotIn('unreadable-diff', kinds)

    def test_inherited_exec_does_not_suppress_unrelated_output(self) -> None:
        for command in ('{ echo hi; }; cat /dev/null',
                        'exec >/dev/null 2>/dev/null; exec >/dev/tty 2>/dev/tty; echo hello',
                        'exec 1>/dev/null; X=1 exec 2>/dev/null; exec >/dev/tty 2>/dev/tty; echo hi',
                        'exec >/dev/null; command -- exec 2>/dev/null; exec >/dev/tty 2>/dev/tty; echo ok',
                        "'X=1' exec >/dev/null; exec 2>/dev/null; echo hi",
                        'command exec >/dev/null; command exec 2>/dev/null; exec >/dev/tty 2>/dev/tty; echo hello'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":"' + command + '"}}')
                self.assertNotIn('hidden-run', kinds)
                self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"trap - EXIT; exec >/dev/null 2>/dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"trap -p; exec >/dev/null 2>/dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        for command in ("exec >/dev/null; eval 'cmd >out' 2>/dev/null",
                        "exec 3>/dev/null; echo '$(cmd >out)'",
                        "exec 3>/dev/null; echo $(date) >out",
                        r'exec 3>/dev/null; cat <<EOF\nhello\nEOF\necho >out',
                        r'exec 3>/dev/null; cat <<EOF\nhello\nEOF'):
            with self.subTest(command=command):
                kinds = findings('+{"scripts":{"test":"' + command + '"}}')
                self.assertNotIn('hidden-run', kinds)
                self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"eval \'echo hi\'; cmd >/dev/null 2>/dev/null"}}')
        self.assertIn('hidden-run', kinds)
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"sh -c \'echo hi\' && cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"bash -o pipefail -c \'echo hi\' >/dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"bash -o; cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        for command in ("eval 'exec >/dev/null'; cmd >out 2>&1",
                        "eval 'exec >/dev/null'; exec >/dev/tty; cmd 2>/dev/null",
                        "eval 'exec >/dev/null' | cat; cmd 2>/dev/null",
                        "cat |& eval 'exec >/dev/null'; cmd 2>/dev/null",
                        "eval 'exec >/dev/null' >out; cmd 2>/dev/null",
                        "eval 'exec >/dev/null'; exec 2>/dev/null & cmd",
                        "eval 'exec >/dev/null'; cat | exec 2>/dev/null; cmd",
                        "eval 'exec >/dev/null'; command exec >out; cmd 2>/dev/null",
                        "eval 'exec >/dev/null'; X=y exec >out; cmd 2>/dev/null",
                        "eval 'exec >/dev/null'; eval 'echo exec >out'",
                        "eval 'exec >/dev/null'; eval 'exec >out'; cmd 2>/dev/null",
                        "eval 'exec >/dev/null'; X=y 2>/dev/null",
                        "eval 'exec >/dev/null'; echo eval 'exec 2>/dev/null'",
                        "eval 'exec >/dev/null'; cmd 2>/dev/null | cat"):
            kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
            self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"echo $(date); cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"echo { hello }; cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings(r'+{"scripts":{"test":"node -e \"if (true) { console.log(1); }\" >/dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"echo $(date) >report; cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"eval \'cat /dev/null\'"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"eval \'echo hi\' \'2>/dev/null\'"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"eval \'echo\' \'$HOME\'; cat /dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"eval \'echo hi\' >/dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings(r'+{"scripts":{"test":"eval \'echo \"2>&1\"\' >/dev/null"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"eval \'cat\' \'/dev/null\' \'>report\'"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings(r'+{"scripts":{"test":"eval \'echo\' \'\">/dev/null\"\'"}}')
        self.assertNotIn('unreadable-diff', kinds)
        kinds = findings('+{"scripts":{"test":"echo \'example; sh -c test /dev/null\'"}}')
        self.assertNotIn('unreadable-diff', kinds)

    def test_partial_hunk_with_unknown_script_scope_is_not_clean(self) -> None:
        self.assertIn('unreadable-diff', findings('+"test":"cmd >/dev/null 2>/dev/null"'))
        self.assertIn('unreadable-diff', findings('+"cmd >/dev/null 2>/dev/null"},'))

    def test_renamed_scripts_parent_activates_unchanged_redirects(self) -> None:
        body = ' {\n-  "custom": {\n+  "scripts": {\n   "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        self.assertIn('hidden-run', findings(body))
        add = block(body=body)
        reformat = block(body=' {\n-  "scripts": {\n+  "scripts"\n+  : {\n   "test": "cmd >/dev/null 2>/dev/null"\n  }\n }')
        self.assertNotIn('transient', [f.kind for f in analyze(parse_history(history(add) + history(reformat, 'b')))])

    def test_parent_line_does_not_disable_other_hook_transient(self) -> None:
        body = ' {\n-  "custom": {\n+  "scripts": {"postinstall":"run",\n   "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        remove = ' {\n-  "scripts": {"postinstall":"run",\n+  "scripts": {\n   "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=body)) + history(block(body=remove), 'b')))
        self.assertTrue(any(f.kind == 'transient' and 'hook-added' in f.text for f in items))

    def test_unchanged_scripts_key_and_added_object_activates_values(self) -> None:
        body = ' {\n  "scripts"\n- : null\n+ : {\n   "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        self.assertIn('hidden-run', findings(body))
        partial = ' {\n  "scripts"\n- : null\n+ : {\n   "test": "ok",'
        self.assertIn('unreadable-diff', findings(partial))
        partial = ' {\n  "scripts"\n- : null\n+ : { "test": "cmd >/dev/null 2>&1",'
        self.assertIn('unreadable-diff', findings(partial))
        nested = ' {\n  "config": {\n-  "scripts": null\n+  "scripts": {\n   "test": "ok",'
        file = parse_history(history(block(body=nested)))[0].files[0]
        self.assertFalse(any(token is None for entries in _script_values(file.new_lines).values()
                             for token, _, _, _, _ in entries))

    def test_multiline_script_reformat_is_not_transient(self) -> None:
        add = ' {\n  "scripts": {\n   "test":\n+   "cmd >/dev/null 2>/dev/null"\n  }\n }'
        reformat = ' {\n  "scripts": {\n-  "test":\n-  "cmd >/dev/null 2>/dev/null"\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=add)) + history(block(body=reformat), 'b')))
        self.assertNotIn('transient', [f.kind for f in items])

    def test_single_line_hidden_script_reformatted_is_not_transient(self) -> None:
        add = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        reformat = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n+  "test":\n+  "cmd >/dev/null 2>/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=add)) + history(block(body=reformat), 'b')))
        self.assertFalse(any(f.kind == 'transient' and f.commit_index == 0 for f in items))
        changed = reformat.replace('"test":\n+', '"other":\n+')
        items = analyze(parse_history(history(block(body=add)) + history(block(body=changed), 'b')))
        self.assertTrue(any(f.kind == 'transient' and f.commit_index == 0 for f in items))
        moved = ' {\n- "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n- }\n+ "metadata": {\n+  "test":\n+  "cmd >/dev/null 2>/dev/null"\n+ }\n }'
        items = analyze(parse_history(history(block(body=add)) + history(block(body=moved), 'b')))
        self.assertTrue(any(f.kind == 'transient' and f.commit_index == 0 for f in items))

    def test_partial_script_reformat_reports_uncertain_removal(self) -> None:
        added = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        changed = '  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n+  "test":\n+  "cmd >/dev/null 2>/dev/null"\n  }'
        partial = block(body=changed).replace('@@ -1,', '@@ -20,').replace(' +1,', ' +20,')
        items = analyze(parse_history(history(block(body=added)) + history(partial, 'b')))
        self.assertTrue(any(f.kind == 'unreadable-diff' for f in items))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertTrue(transient)
        self.assertTrue(all('may have been removed' in f.text for f in transient))

    def test_partial_later_script_value_does_not_prove_removal(self) -> None:
        added = ' {\n  "scripts": {\n+  "test": "node .x.js", "lint": "safe"\n  }\n }'
        partial = ' {\n  "scripts": {\n-  "test": "node .x.js", "lint": "safe"\n+  "test":'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=partial), 'b')))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(transient), 1)
        self.assertIn('may have been removed', transient[0].text)
        no_colon = partial[:-1]
        items = analyze(parse_history(history(block(body=added)) + history(block(body=no_colon), 'b')))
        self.assertTrue(any(f.kind == 'transient' and 'may have been removed' in f.text for f in items))
        other_key = partial.replace('+  "test":', '+  "other":')
        items = analyze(parse_history(history(block(body=added)) + history(block(body=other_key), 'b')))
        self.assertTrue(any(f.kind == 'transient' and 'may have been removed' in f.text for f in items))
        unrelated_value = ' {\n  "scripts": {\n-  "test": "node .x.js", "lint": "safe"\n  },\n  "metadata": {\n   "label": "test"'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=unrelated_value), 'b')))
        self.assertTrue(any(f.kind == 'transient' and 'was removed' in f.text for f in items))
        unrelated_key = unrelated_value.rsplit('"label": "test"', 1)[0] + '"test":'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=unrelated_key), 'b')))
        self.assertTrue(any(f.kind == 'transient' and 'was removed' in f.text for f in items))
        complete = partial + ' "safe"\n  }\n }'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=complete), 'b')))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(transient), 1)
        self.assertIn('was removed', transient[0].text)

    def test_unrelated_partial_hunks_do_not_weaken_removal(self) -> None:
        added = ' {\n  "scripts": {\n+  "test": "node .x.js"\n  }\n }'
        removal = ' {\n  "scripts": {\n-  "test": "node .x.js"\n  }\n }'
        for tail in (' "metadata": {\n+ "test":', ' "files": [\n  "README.md",\n+ "test"'):
            hunk_header, hunk_body = block(body=tail).split('@@ ', 1)[1].split(' @@\n', 1)
            old_range, new_range = hunk_header.split(' ')
            later = block(body=removal) + '@@ ' + old_range.replace('-1,', '-20,') + ' ' + new_range.replace('+1,', '+20,') + ' @@\n' + hunk_body
            items = analyze(parse_history(history(block(body=added)) + history(later, 'b')))
            self.assertTrue(any(f.kind == 'transient' and f.commit_index == 0 and 'was removed' in f.text for f in items))

    def test_incomplete_scripts_property_and_removal_after_reformat(self) -> None:
        added = ' {\n  "scripts": {\n+  "test": "node .x.js", "lint": "safe"\n  }\n }'
        incomplete = ' {\n- "scripts": {"test": "node .x.js", "lint": "safe"}\n+ "scripts":'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=incomplete), 'b')))
        self.assertTrue(any(f.kind == 'transient' and 'may have been removed' in f.text for f in items))
        reformat = ' {\n  "scripts": {\n-  "test": "node .x.js", "lint": "safe"\n+  "test":\n+  "node .x.js",\n+  "lint": "safe"\n  }\n }'
        open_scripts = ' {\n- "scripts": {"test": "node .x.js", "lint": "safe"}\n+ "scripts": {'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=open_scripts), 'b')))
        self.assertTrue(any(f.kind == 'transient' and f.commit_index == 0 and 'may have been removed' in f.text for f in items))
        truncated = ' {\n  "scripts": {\n-  "test":\n-  "node .x.js",\n+  "test": "node .x.js'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=reformat), 'b') + history(block(body=truncated), 'c')))
        self.assertTrue(any(f.kind == 'transient' and f.commit_index == 0 and 'may have been removed' in f.text for f in items))
        removal = ' {\n  "scripts": {\n-  "test":\n-  "node .x.js",\n   "lint": "safe"\n  }\n }'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=reformat), 'b') + history(block(body=removal), 'c')))
        original = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(original), 1)
        self.assertIn('was removed', original[0].text)
        self.assertTrue(original[0].text.endswith('in ' + 'c' * 40))

    def test_hidden_script_retention_checks_decoded_value_and_specific_key(self) -> None:
        add = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        escaped = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n+  "test":\n+  "cmd >\\/dev/null 2>\\/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=add)) + history(block(body=escaped), 'b')))
        self.assertFalse(any(f.kind == 'transient' and f.commit_index == 0 for f in items))
        add = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null", "lint": "safe"\n  }\n }'
        removal = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null", "lint": "safe"\n+  "lint":\n+  "safe"\n  }\n }'
        items = analyze(parse_history(history(block(body=add)) + history(block(body=removal), 'b')))
        self.assertTrue(any(f.kind == 'transient' and f.commit_index == 0 for f in items))
        add = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null", "lint": "run >/dev/null 2>/dev/null"\n  }\n }'
        removal = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null", "lint": "run >/dev/null 2>/dev/null"\n+  "lint":\n+  "run >/dev/null 2>/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=add)) + history(block(body=removal), 'b')))
        self.assertEqual(sum(f.kind == 'transient' and f.commit_index == 0 for f in items), 1)

    def test_retained_hidden_scripts_are_indexed_once_per_diff(self) -> None:
        lines = ['  "s{}": "node .a.js"'.format(i) for i in range(50)]
        add = ' {\n  "scripts": {\n' + '\n'.join('+' + line + (',' if i < 49 else '') for i, line in enumerate(lines)) + '\n  }\n }'
        changed = ' {\n  "scripts": {\n' + '\n'.join('-' + line + (',' if i < 49 else '') + '\n+' + line.replace(': ', ':\n+   ') + (',' if i < 49 else '') for i, line in enumerate(lines)) + '\n  }\n }'
        commits = parse_history(history(block(body=add)) + history(block(body=changed), 'b'))
        with patch('hook_history_check.analyze._script_values', wraps=_script_values) as parse:
            items = analyze(commits)
        self.assertFalse(any(item.kind == 'transient' for item in items))
        self.assertLessEqual(parse.call_count, 8)

    def test_partial_hunk_removal_of_reformatted_hidden_script_is_transient(self) -> None:
        added = (' {\n  "scripts": {\n+  "a": "1",\n+  "b": "2",\n+  "c": "3",\n'
                 '+  "d": "4",\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }')
        reformat = (' {\n  "scripts": {\n   "a": "1",\n   "b": "2",\n   "c": "3",\n'
                    '   "d": "4",\n-  "test": "cmd >/dev/null 2>/dev/null"\n'
                    '+  "test":\n+  "cmd >/dev/null 2>/dev/null"\n  }\n }')
        removal_body = ('   "b": "2",\n   "c": "3",\n   "d": "4",\n'
                        '-  "test":\n-  "cmd >/dev/null 2>/dev/null"\n  }\n }')
        removal = block(body=removal_body).replace('@@ -1,', '@@ -4,').replace(' +1,', ' +4,')
        items = analyze(parse_history(history(block(body=added)) + history(block(body=reformat), 'b') + history(removal, 'c')))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(transient), 1)
        self.assertIn('may have been removed', transient[0].text)
        self.assertTrue(transient[0].text.endswith('in ' + 'c' * 40))

    def test_retained_hidden_script_across_hunks_and_context_lines_is_not_transient(self) -> None:
        added = (' {\n  "scripts": {\n+  "s1": "1",\n+  "s2": "2",\n+  "s3": "3",\n'
                 '+  "s4": "4",\n+  "s5": "5",\n+  "s6": "6",\n+  "s7": "7",\n'
                 '+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }')
        hunk1 = ' {\n  "scripts": {\n+  "test":\n+  "cmd >/dev/null 2>/dev/null",\n   "s1": "1",\n   "s2": "2",'
        hunk2 = '   "s5": "5",\n   "s6": "6",\n   "s7": "7",\n-  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        header2, body2 = block(body=hunk2).split('@@ ', 1)[1].split(' @@\n', 1)
        old_r, new_r = header2.split(' ')
        moved = block(body=hunk1) + '@@ ' + old_r.replace('-1,', '-7,') + ' ' + new_r.replace('+1,', '+9,') + ' @@\n' + body2
        items = analyze(parse_history(history(block(body=added)) + history(moved, 'b')))
        self.assertFalse(any(f.kind == 'transient' and f.commit_index == 0 for f in items))
        dup_add = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null",\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        dup_drop = ' {\n  "scripts": {\n   "test": "cmd >/dev/null 2>/dev/null",\n-  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=dup_add)) + history(block(body=dup_drop), 'b')))
        self.assertFalse(any(f.kind == 'transient' and f.commit_index == 0 for f in items))
        meta_add = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  },\n  "metadata": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        meta_drop = ' {\n  "scripts": {\n   "test": "cmd >/dev/null 2>/dev/null"\n  },\n  "metadata": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        items = analyze(parse_history(history(block(body=meta_add)) + history(block(body=meta_drop), 'b')))
        self.assertFalse(any(f.kind == 'transient' and f.commit_index == 0 for f in items))

    def test_escaped_and_non_ascii_script_keys_track_transient_removal(self) -> None:
        for added, removed in (
            ('+{"scripts":{"\\u0074est":"cmd >/dev/null 2>/dev/null"}}',
             '-{"scripts":{"\\u0074est":"cmd >/dev/null 2>/dev/null"}}\n+{}'),
            (' {\n  "scripts": {\n+  "t\u00e9st": "cmd >/dev/null 2>/dev/null", "lint": "safe"\n  }\n }',
             ' {\n  "scripts": {\n-  "t\u00e9st": "cmd >/dev/null 2>/dev/null", "lint": "safe"\n+  "lint": "safe"\n  }\n }'),
        ):
            items = analyze(parse_history(history(block(body=added)) + history(block(body=removed), 'b')))
            transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
            self.assertEqual(len(transient), 1)
            self.assertIn('was removed', transient[0].text)

    def test_unterminated_strings_and_truncated_root_keys_stay_uncertain(self) -> None:
        added = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        brace_in_unterminated = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n+  "other": "echo }'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=brace_in_unterminated), 'b')))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(transient), 1)
        self.assertIn('may have been removed', transient[0].text)
        for truncated_root in (
            ' {\n-  "scripts": {"test": "cmd >/dev/null 2>/dev/null"}\n+  "scri',
            ' {\n-  "scripts": {"test": "cmd >/dev/null 2>/dev/null"}\n+  "scri }',
        ):
            items = analyze(parse_history(history(block(body=added)) + history(block(body=truncated_root), 'b')))
            transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
            self.assertEqual(len(transient), 1)
            self.assertIn('may have been removed', transient[0].text)
        unrelated_unterminated = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n  },\n  "metadata": {\n+  "label": "echo }'
        items = analyze(parse_history(history(block(body=added)) + history(block(body=unrelated_unterminated), 'b')))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(transient), 1)
        self.assertIn('was removed', transient[0].text)
        for nested_open in (
            ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n+  "other": {\n+    "a": "1"',
            ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n+  "other": [\n+    "a"',
        ):
            items = analyze(parse_history(history(block(body=added)) + history(block(body=nested_open), 'b')))
            transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
            self.assertEqual(len(transient), 1)
            self.assertIn('may have been removed', transient[0].text)
        removal = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n  },'
        for colon_hunk in (
            '+  : "cmd >/dev/null 2>/dev/null"',
            '+  : "cmd >/dev/null',
            '+  :',
        ):
            header, body = block(body=colon_hunk).split('@@ ', 1)[1].split(' @@\n', 1)
            old_r, new_r = header.split(' ')
            later = block(body=removal) + '@@ ' + old_r.replace('-1,', '-20,') + ' ' + new_r.replace('+1,', '+19,') + ' @@\n' + body
            items = analyze(parse_history(history(block(body=added)) + history(later, 'b')))
            transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
            self.assertEqual(len(transient), 1)
            self.assertIn('may have been removed', transient[0].text)

    def test_unknown_scope_context_unkeyed_brace_and_added_colon_anchor(self) -> None:
        added = ' {\n  "scripts": {\n+  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        removal = ' {\n  "scripts": {\n-  "test": "cmd >/dev/null 2>/dev/null"\n  }\n }'
        for extra_hunk in (
            '   "test": "cmd >/dev/null 2>/dev/null"\n+  "lint": "safe"',
            '   "cmd >/dev/null 2>/dev/null"\n+  "lint": "safe"',
            '   {\n+  "lint": "safe"',
            '   : {\n+  "lint": "safe"',
            '   {\n+  "test":',
        ):
            header, body = block(body=extra_hunk).split('@@ ', 1)[1].split(' @@\n', 1)
            old_r, new_r = header.split(' ')
            later = block(body=removal) + '@@ ' + old_r.replace('-1,', '-20,') + ' ' + new_r.replace('+1,', '+19,') + ' @@\n' + body
            items = analyze(parse_history(history(block(body=added)) + history(later, 'b')))
            transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
            self.assertEqual(len(transient), 1)
            self.assertIn('may have been removed', transient[0].text)
        array_obj = '   "items": [\n   {\n+  "name": "safe"'
        header, body = block(body=array_obj).split('@@ ', 1)[1].split(' @@\n', 1)
        old_r, new_r = header.split(' ')
        later = block(body=removal) + '@@ ' + old_r.replace('-1,', '-20,') + ' ' + new_r.replace('+1,', '+19,') + ' @@\n' + body
        items = analyze(parse_history(history(block(body=added)) + history(later, 'b')))
        transient = [f for f in items if f.kind == 'transient' and f.commit_index == 0]
        self.assertEqual(len(transient), 1)
        self.assertIn('was removed', transient[0].text)
        colon_context = '+  :\n   "cmd >/dev/null 2>/dev/null"'
        partial = block(body=colon_context).replace('@@ -1,', '@@ -20,').replace(' +1,', ' +20,')
        items = analyze(parse_history(history(partial)))
        unreadable = [f for f in items if f.kind == 'unreadable-diff']
        self.assertTrue(any(f.line == 20 for f in unreadable))

    def test_one_line_hook_reformatted_across_lines_is_not_transient(self) -> None:
        added = block(body='+{"scripts":{"postinstall":"run"}}')
        changed = block(body='-{"scripts":{"postinstall":"run"}}\n+{\n+ "scripts": {\n+  "postinstall": "run"\n+ }\n+}')
        items = analyze(parse_history(history(added) + history(changed, 'b')))
        self.assertFalse(any(item.kind == 'transient' and item.commit_index == 0 for item in items))

    def test_same_key_in_dependencies_does_not_retain_removed_hook(self) -> None:
        added = block(body='+{"scripts":{"postinstall":"run"}}')
        changed = block(body='-{"scripts":{"postinstall":"run"}}\n+{"scripts":{},"dependencies":{"postinstall":"1"}}')
        items = analyze(parse_history(history(added) + history(changed, 'b')))
        self.assertTrue(any(item.kind == 'transient' and item.commit_index == 0 for item in items))

    def test_run_devnull_alone_not_flagged(self) -> None:
        self.assertEqual(findings('+\"lint\": \"lint >/dev/null\"'), [])

    def test_run_dot_bin_folder_not_flagged(self) -> None:
        self.assertEqual(findings('+\"test\": \".bin/run.js\"'), [])

    def test_run_normal_script_not_flagged(self) -> None:
        self.assertEqual(findings('+\"test\": \"node run.js\"'), [])

    def test_run_two_reasons_two_findings(self) -> None:
        self.assertEqual(findings('+{"scripts":{"test":"node .run.js >/dev/null 2>&1"}}').count('hidden-run'), 2)

    def test_noclobber_output_redirects_are_analyzed(self) -> None:
        for command in ('payload >|/dev/null 2>&1',
                        'payload 2>|/dev/null 1>|/dev/null',
                        'exec >|/dev/null 2>&1; payload',
                        'exec 1>|/dev/null 2>|/dev/null; payload',
                        'exec >|/dev/null; payload 2>&1',
                        'exec 2>|/dev/null; payload >|/dev/null',
                        'exec 3>|/dev/null 1>&3 2>&3; payload',
                        "payload >|'/dev/null' 2>&1"):
            with self.subTest(command=command):
                line = '+' + json.dumps({'scripts': {'test': command}})
                self.assertIn('hidden-run', findings(line))
        for command in ("printf '%s' '>|/dev/null'", 'payload >|/dev/null'):
            with self.subTest(command=command):
                line = '+' + json.dumps({'scripts': {'test': command}})
                self.assertNotIn('hidden-run', findings(line))
        line = '+' + json.dumps({'scripts': {'test': r'printf \>|exec >/dev/null 2>&1; payload'}})
        self.assertNotIn('hidden-run', findings(line))
        line = '+' + json.dumps({'scripts': {'test': "printf >|trap 'payload' EXIT; exec >|/dev/null 2>&1"}})
        self.assertEqual(findings(line), [])
        for command in ("3>|report trap 'payload' EXIT; exec >|/dev/null 2>&1",
                        '{ payload 2>&1; } 3>|report 1>|/dev/null'):
            with self.subTest(command=command):
                line = '+' + json.dumps({'scripts': {'test': command}})
                self.assertTrue({'hidden-run', 'unreadable-diff'} & set(findings(line)))

    def test_file_dot_sh_new_flagged(self) -> None:
        self.assertIn('hidden-file', findings('+x', '.run.sh', 'new file mode 100755\n'))

    def test_file_dot_mjs_new_flagged(self) -> None:
        self.assertIn('hidden-file', findings('+x', '.run.mjs', 'new file mode 100755\n'))

    def test_file_dot_other_script_suffixes_new_flagged(self) -> None:
        for name in ('.payload.py', '.payload.ts', 'tools/.p.mts', '.p.cts', '.p.bash', '.p.zsh', '.p.pl', '.p.rb', '.p.php', '.p.ps1'):
            with self.subTest(name=name):
                self.assertIn('hidden-file', findings('+x', name, 'new file mode 100644\n'))

    def test_dot_run_other_script_suffixes_flagged(self) -> None:
        for command in ('python .payload.py', 'python3 .payload.py', 'tsx ./.payload.ts', 'ruby tools/.p.rb',
                        'bash .p.bash', 'bun .p.ts', 'perl .p.pl', 'php .p.php'):
            with self.subTest(command=command):
                self.assertIn('hidden-run', findings('+' + json.dumps({'scripts': {'test': command}})))
        # Unknown wrappers, options and subcommands are uncertain, never clean.
        for command in ('npx tsx ./.payload.ts', 'python3 -u .payload.py', 'deno run .p.ts'):
            with self.subTest(command=command):
                self.assertIn('unreadable-diff', findings('+' + json.dumps({'scripts': {'test': command}})))
        for command in ('ruff check --extend-exclude=.py', 'eslint . --ext .ts,.py', 'echo .payload.py'):
            with self.subTest(command=command):
                self.assertNotIn('hidden-run', findings('+' + json.dumps({'scripts': {'test': command}})))

    def test_file_extensionless_executable_dot_file_flagged(self) -> None:
        self.assertEqual(findings('+x', 'tools/.payload', 'new file mode 100755\n'), ['hidden-file'])
        self.assertEqual(findings('+x', '.payload', 'new file mode 100644\n'), [])
        self.assertEqual(findings('+x', '.env.local', 'new file mode 100755\n'), [])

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

    def test_heredoc_subst_source_param_dq_case_pattern_and_nested_braces(self) -> None:
        for command in (
                'cat <<EOF\n$(node .hidden.js)\nEOF',
                'cat <<EOF\n`node .hidden.js`\nEOF',
                'cat <<EOF\n$\\\n(node .hidden.js)\nEOF',
                'source .hidden.sh',
                '. ./.hidden.sh',
                "source /dev/stdin <<'EOF'\nnode .hidden.js\nEOF",
                '. /dev/stdin <<EOF\n./.hidden.sh\nEOF',
                "cat <<''\n'\n\n./.hidden.sh",
                'cat <<""\n"\n\n./.hidden.sh',
                "cat <<\\\nEOF\n'\nEOF\n./.hidden.sh",
                "cat <\\\n<EOF\n'\nEOF\n./.hidden.sh",
                "cat <<-\\\nEOF\n\t'\n\tEOF\n./.hidden.sh",
                'echo "${x#\'"\'}" # comment\nnode .hidden.js',
                'echo "${x#\'"\'}" && echo "}" # comment\nnode .hidden.js',
                'echo "${x/$\'"\'/}" # comment\nnode .hidden.js',
                'echo $(case x in a|esac) node .hidden.js ;; esac)',
                'echo $(case x in (esac) node .hidden.js ;; esac)',
                'node ${x/${y:-/}/.hidden.js}',
                'node ${x/[a/.hidden.js}',
                'node ${x/[]/.hidden.js}',
                'node ${x/[a/]/.hidden.js}',
                'node .hidden${u:-.j}{s,x}',
                'node dir${u:-/.hidden}{a,b}.{js,ts}',
                'node ${u:-/.hidden.j}{s,x}',
                'node .hidden.{1..4}{1..4}{1..4}{a,{.j,x}{s,t}}',
                'node .hidden.{1..4}{1..4}{1..4}{a,.{j,x}s}',
                'node {a,x/{{.hidden,y},z}}{1..4}{1..4}{1..4}.js',
                'node FOO={a,{b,.hidden}}{1..4}{1..4}{1..4}.js',
                "cat <<$'EOF'\nhello\nEOF\n./.hidden.sh",
                'cat <<$"EOF"\nhello\nEOF\n./.hidden.sh',
                "cat <<$'E\\x4fF'\nhello\nEOF\nnode .hidden.js",
                "cat <<$'EOF'\nhello\n$EOF\n./.hidden.sh",
                'cat <<$"EOF"\nhello\n$EOF\n./.hidden.sh',
                'echo "${#a[\'"\']}" # "\n./.hidden.sh\necho "}"',
                'echo "${!a[\'"\']}" # "\n./.hidden.sh\necho "}"',
                'echo "${x:-\'"\'}" # "\n./.hidden.sh\necho "}"',
                'echo "${x:+\'"\'}" # "\n./.hidden.sh\necho "}"',
                'x="[a"; node ${x/[a/.payload[1].js}',
                'node "${x/[a/.payload[1].js}"',
                './.hidden."$v"sh',
                "node .hidden.$v'js'",
                'node .hidden.j"$v"s',
                r'node .hidden.$v\j\s',
                "node .hidden.$v$'js'",
                'node ${u:-.hidden.j$v}{s,x}',
                'cat <<<EOF\n./.hidden.sh',
                'cat <\\\n<<EOF\n./.hidden.sh',
                'cat <<< "EOF"\nnode .hidden.js',
                "cat <<$\\\n'EOF'\nhello\nEOF\n./.hidden.sh",
                'cat <<$\\\n"EOF"\nhello\nEOF\n./.hidden.sh',
                'node ${u:-.hidden."$v"js}',
                "node ${u:-.hidden.$v'js'}",
                r'node ${u:-.hidden.$v\j\s}',
                "node ${u:-.hidden.$v$'js'}",
                'node ${u:-.hidden.$v$"js"}',
                'node ${x/$(true)/.hidden.js}',
                'node ${x/$(echo a/b)/.hidden.js}',
                'node ${x/`true`/.hidden.js}',
                'node ${x/`echo a/b`/.hidden.js}',
                'node ${x/"$(echo a/b)"/.hidden.js}',
                'node ${x/"`echo a/b`"/.hidden.js}',
                'node ${x//$(echo a/b)/.hidden.js}',
                'node .hidden.$v$(true)js',
                'node .hidden.$v`true`js',
                'node ".hidden.$v$(true)js"',
                'node .hidden.j$v$(true)s',
                './.hidden.$v$(true)sh',
                'node a${u:-/}.hidden.js',
                'node .${u:-/}.hidden.js',
                './a${u:-/}.hidden.sh',
                'node a${x/a/b/}.hidden.js',
                'node .hidden.${u:+foo}js',
                'node .hidden.j${u:+foo}s',
                './.hidden.${u:+foo}sh',
                'node .hidden.${u#foo}js',
                'node .hidden.${u%foo}js',
                'node .hidden.${u/a/foo}js',
                'node .hidden${u:+foo/bar}.js',
                'node {a,.hidden}${u:+foo/bar}.js',
                '((1 << 2))\n./.hidden.sh',
                '((1 << 2))\nnode .hidden.js',
                '((a <<= 1))\n./.hidden.sh',
                'a[1<<2]=0\n./.hidden.sh',
                'for ((i=0; i < (1<<2); i++)); do\n./.hidden.sh\ndone',
                'echo "$((1 << 2))"\n./.hidden.sh',
                "(((echo ok # '\n); ./.hidden.sh # '\n))",
                "(((echo ok # '\n); ./.hidden.sh # '\n) )",
                "((echo ok # '\n); ./.hidden.sh # '\n)",
                "echo a[1 # '\n./.hidden.sh # ']=1",
                "echo a[1 # '\nb[1 << 2]=1\n./.hidden.sh",
                "echo a['\nb[1 << 2]=1\n./.hidden.sh",
                'node .hidden.j${v}s$w',
                'node .hidden.j${v}s${w}',
                'node FOO=.hidden.j${v}s$w',
                'node x${a:+1}${b:+2}${c:+3}${d:+4}${e:+5}${f:+6}${g:-/}.hidden.js',
                'node x${a:+1}${b:+2}${c:+3}${d:+4}${e:+5}${f:+6}${g:-/.hidden}.js',
                'bash --rcfile${u:-=}.hidden.sh',
                'bash --rcfile${u:-=}${v:-.hidden.sh}',
                'bash --rcfile${u:-=}{b,.hidden}.sh',
                'node a${x:-/}{b,.hidden}${y:+foo/bar}.js',
                'echo $[1 << 2]\n./.hidden.sh',
                'echo "$[1 << 2]"\n./.hidden.sh',
                'echo ${x:-$[1 << 2]}\n./.hidden.sh',
                "echo $[1 # '\n./.hidden.sh # '",
                'echo a[1; b[1 << 2]=1\n./.hidden.sh',
                'echo a[1 && b[1 << 2]=1\n./.hidden.sh',
                'echo a[b[1]=1; c[1 << 2]=1\n./.hidden.sh',
                'a[\n1 << 2\n]=1\n./.hidden.sh',
                "cat <<'EOF'\n'\nEOF\nb[1 << 2]=1\n./.hidden.sh",
                "((cat <<'EOF'\necho '\nEOF\n); ./.hidden.sh # '\n)",
                'node ${DOT:-.}hidden{a,b}.js',
                'echo "$(node \'.payload script.js\')"',
                "cat '.payload script.js' | env sh",
                "cat '.payload script.js' | env -i FOO=1 sh"):
            with self.subTest(flagged=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertTrue(set(kinds) & {'hidden-run', 'unreadable-diff'})
        for command in (
                "cat <<'EOF'\n$(node .hidden.js)\nEOF",
                "cat <<$'EOF'\nhello\nEOF\necho ok",
                'cat <<$"EOF"\nhello\nEOF\necho ok',
                "cat <<''\n'\n\necho ok",
                "cat <<\\\nEOF\n'\nEOF\necho ok",
                'echo "${x#\'"\'}" && echo ok',
                'echo "${x:-don\'t}" && echo ok',
                'echo $(case x in a|esac) echo ok ;; esac)',
                'cp src/{a,b}{c,d}{e,f}{g,h}.{ts,map}',
                'cp src/{a,b}{c,d}{e,f}{g,h}.{js,mjs}',
                'node "$DIR"app.js',
                "node .hidden.'$v'js",
                'source .env',
                'node a${x:-/}{b,c}${y:+foo/bar}.js',
                'bash --rcfile${u:-=}{b,c}.sh',
                'echo $[1 << 2]\necho ok',
                '(( 16#ff << 1 )); echo ok',
                'cp src/{index,utils}${EXT:-.js} dist/',
                'node src/{index,utils}${EXT:-.js}',
                'node src/{index,utils}${EXT:-.j}s',
                'node src/{index,utils}${DOT:-.}js',
                'cp src/{index,utils}.test.js dist/',
                '''echo '$(node ".payload script.js")' ''',
                '''echo '`node ".payload script.js"`' ''',
                '''echo "<(node '.payload script.js')"''',
                '''echo "\\$(node '.payload script.js')"''',
                '''printf sh < input '.payload script.js' ''',
                '''printf node '.payload script.js' | cat'''):
            with self.subTest(clean=command):
                kinds = findings('+{"scripts":{"test":' + json.dumps(command) + '}}')
                self.assertEqual(kinds, [])
        self.assertEqual(findings('+{"scripts":{"test":' + json.dumps('node {1..9}{1..9}' + '{' * 8000 + '.js') + '}}'), [])
        self.assertEqual(findings('+{"scripts":{"test":' + json.dumps('node {1..9}{1..9}' + '{' * 8000 + '}' * 8000 + '.js') + '}}'), [])
        self.assertEqual(findings('+{"scripts":{"test":' + json.dumps('node ' + '{' * 8000 + '}' * 8000 + '{a,b}.js') + '}}'), [])
        nested_sh = 'node .hidden.js'
        for _ in range(6):
            nested_sh = 'sh -c ' + "'" + nested_sh.replace("'", "'\"'\"'") + "'"
        self.assertTrue(set(findings('+{"scripts":{"test":' + json.dumps(nested_sh) + '}}')) & {'hidden-run', 'unreadable-diff'})
        nested_clean = 'echo hello world'
        for _ in range(6):
            nested_clean = 'sh -c ' + "'" + nested_clean.replace("'", "'\"'\"'") + "'"
        self.assertEqual(findings('+{"scripts":{"test":' + json.dumps(nested_clean) + '}}'), [])

    def test_cli_empty_stdout_on_error(self) -> None:
        self.assertEqual(run(['-'])[1], '')

    def test_truncated_git_file_blocks_rejected_while_metadata_only_blocks_accepted(self) -> None:
        for truncated in (
            'diff --git a/package.json b/package.json\n',
            'diff --git a/package.json b/package.json\nindex 1111111..2222222 100644\n',
            'diff --git a/package.json b/package.json\nnew file mode 100644\n',
            'diff --git a/package.json b/package.json\ndeleted file mode 100644\n',
            'diff --git a/package.json b/package.json\nnew file mode 100644\nindex 0000000..1234567\n',
            'diff --git a/package.json b/package.json\n--- a/package.json\n',
            'diff --git a/package.json b/package.json\nold mode 100644\nnew mode 100755\nindex 1111111..2222222\n',
            'diff --git a/a.json b/package.json\nrename to package.json\n',
            'diff --git a/a.json b/package.json\ncopy to package.json\n',
            'diff --git a/a.json b/package.json\nrename from a.json\nrename to package.json\n',
            'diff --git a/a.json b/package.json\ncopy from a.json\ncopy to package.json\n',
            'diff --git a/a.json b/package.json\nsimilarity index 63%\nrename from a.json\nrename to package.json\n',
            'diff --git a/a.json b/package.json\nsimilarity index 63%\ncopy from a.json\ncopy to package.json\n',
            'diff --git a/a.json b/package.json\nold mode 100644\nnew mode 100755\nsimilarity index 63%\nrename from a.json\nrename to package.json\n',
            'diff --git a/a.json b/package.json\nsimilarity index 80%\nrename from a.json\nrename to package.json\nindex 1111111..2222222 100644\n',
        ):
            with self.subTest(truncated=truncated):
                with self.assertRaises(InputError):
                    parse_history(truncated)
        for metadata_only in (
            'diff --git a/script.sh b/script.sh\nold mode 100644\nnew mode 100755\n',
            'diff --git a/old.txt b/new.txt\nsimilarity index 100%\nrename from old.txt\nrename to new.txt\n',
            'diff --git a/old.txt b/new.txt\nold mode 100644\nnew mode 100755\nsimilarity index 100%\nrename from old.txt\nrename to new.txt\n',
            'diff --git a/old.txt b/copy.txt\nsimilarity index 100%\ncopy from old.txt\ncopy to copy.txt\n',
            'diff --git a/empty.txt b/empty.txt\nnew file mode 100644\nindex 0000000..e69de29\n',
            'diff --git a/empty.txt b/empty.txt\ndeleted file mode 100644\nindex e69de29..0000000\n',
        ):
            with self.subTest(metadata_only=metadata_only):
                commits = parse_history(metadata_only)
                self.assertEqual(len(commits), 1)
                self.assertEqual(len(commits[0].files), 1)
                self.assertTrue(commits[0].files[0].readable)

    def test_empty_blob_index_accepts_four_char_abbreviations(self) -> None:
        # git log -p --abbrev=4 (or core.abbrev=4) prints 'index 0000..e69d'.
        for metadata_only in (
            'diff --git a/empty.txt b/empty.txt\nnew file mode 100644\nindex 0000..e69d\n',
            'diff --git a/empty.txt b/empty.txt\ndeleted file mode 100644\nindex e69d..0000\n',
            'diff --git a/empty.txt b/empty.txt\nnew file mode 100644\nindex 00000..e69de\n',
            'diff --git a/empty.txt b/empty.txt\nnew file mode 100644\nindex 0000..473a\n',
        ):
            with self.subTest(metadata_only=metadata_only):
                files = parse_history(metadata_only)[0].files
                self.assertEqual(len(files), 1)
                self.assertTrue(files[0].readable)
        # The empty-blob prefix check stays: a non-empty blob or a too-short
        # hash still needs a hunk.
        for truncated in (
            'diff --git a/x.txt b/x.txt\nnew file mode 100644\nindex 0000..1234\n',
            'diff --git a/x.txt b/x.txt\nnew file mode 100644\nindex 000..e69\n',
            'diff --git a/x.txt b/x.txt\ndeleted file mode 100644\nindex e69d..0001\n',
        ):
            with self.subTest(truncated=truncated):
                with self.assertRaises(InputError):
                    parse_history(truncated)

    def test_patchless_merge_commits_reported_as_unreadable(self) -> None:
        p1, p2, merge_hash = '1' * 40, '2' * 40, '3' * 40
        patchless_parents = 'commit {} parents:{} {}\n'.format(merge_hash, p1, p2)
        items = analyze(parse_history(patchless_parents))
        self.assertEqual([item.kind for item in items], ['unreadable-diff'])
        self.assertIn(merge_hash, items[0].text)

        patchless_default = 'commit {}\nMerge: 1111111 2222222\nAuthor: Example <example@invalid>\n\n    Merge branch\n'.format(merge_hash)
        items_default = analyze(parse_history(patchless_default))
        self.assertEqual([item.kind for item in items_default], ['unreadable-diff'])

        # A non-merge commit mentioning "Merge:" in its message body stays clean.
        msg_body = 'commit {} parents:{}\n\n    Merge: 1111111 2222222\n'.format(merge_hash, p1)
        self.assertEqual(analyze(parse_history(msg_body)), [])

        # A merge commit with explicit diff blocks is inspected normally.
        merge_with_diff = (
            'commit {} parents:{} {}\n'.format(merge_hash, p1, p2)
            + 'diff --git a/readme.txt b/readme.txt\n--- a/readme.txt\n+++ b/readme.txt\n@@ -1 +1 @@\n-old\n+new\n'
        )
        self.assertEqual(analyze(parse_history(merge_with_diff)), [])

        # Separate per-parent records (-m) where one parent has a diff and the other is empty stays clean.
        separate_merge = merge_with_diff + 'commit {} parents:{} {}\n'.format(merge_hash, p1, p2)
        self.assertEqual(analyze(parse_history(separate_merge)), [])

        # Combined merge diff emits one unreadable-diff, not two.
        combined_merge = (
            'commit {} parents:{} {}\n'.format(merge_hash, p1, p2)
            + 'diff --cc package.json\nindex 1111111,2222222..3333333\n'
        )
        self.assertEqual([item.kind for item in analyze(parse_history(combined_merge))], ['unreadable-diff'])

        # Separate per-parent records (-m) adding the same hook relative to both parents coalesce into one commit and one finding.
        hook_diff = (
            'diff --git a/package.json b/package.json\n--- a/package.json\n+++ b/package.json\n'
            '@@ -1,4 +1,5 @@\n {\n   "scripts": {\n+    "postinstall": "node install.js"\n   }\n }\n'
        )
        dup_merge = (
            'commit {} parents:{} {}\n'.format(merge_hash, p1, p2) + hook_diff
            + 'commit {} parents:{} {}\n'.format(merge_hash, p1, p2) + hook_diff
        )
        dup_commits = parse_history(dup_merge)
        self.assertEqual(len(dup_commits), 1)
        dup_findings = analyze(dup_commits)
        self.assertEqual([item.kind for item in dup_findings], ['hook-added'])
        self.assertIn('summary: 1 findings in 1 commits\n', render(dup_commits, dup_findings)[0])

        # Removing that hook in a descendant emits one transient finding, not two.
        c4 = '4' * 40
        remove_diff = (
            'commit {} parents:{}\n'.format(c4, merge_hash)
            + 'diff --git a/package.json b/package.json\n--- a/package.json\n+++ b/package.json\n'
            + '@@ -1,5 +1,4 @@\n {\n   "scripts": {\n-    "postinstall": "node install.js"\n   }\n }\n'
        )
        transient_commits = parse_history(dup_merge + remove_diff)
        self.assertEqual(len(transient_commits), 2)
        transient_findings = analyze(transient_commits)
        self.assertEqual([item.kind for item in transient_findings], ['hook-added', 'transient'])
        self.assertIn('summary: 2 findings in 2 commits\n', render(transient_commits, transient_findings)[0])

PATTERN = '1111111111111111111111111111111111111111: hidden-file: .ci-ab12cd.sh: new file with a dot-name and a script suffix\n1111111111111111111111111111111111111111: transient: hidden-file .ci-ab12cd.sh was removed again in 4444444444444444444444444444444444444444\n2222222222222222222222222222222222222222: hook-added: package.json:6: added "postinstall" line\n2222222222222222222222222222222222222222: hidden-run: package.json:6: added line runs a dot-named local file\n2222222222222222222222222222222222222222: transient: hidden-run package.json:6 was removed again in 3333333333333333333333333333333333333333\n2222222222222222222222222222222222222222: transient: hook-added package.json:6 was removed again in 3333333333333333333333333333333333333333\nsummary: 6 findings in 4 commits\n'
BAD = 'dddddddddddddddddddddddddddddddddddddddd: hook-added: packages/app/package.json:7: added "prepare" line\neeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee: hidden-run: package.json:6: added line runs a dot-named local file\neeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee: hidden-run: package.json:7: added line sends all output to /dev/null\nffffffffffffffffffffffffffffffffffffffff: hidden-file: tools/.run.mjs: new file with a dot-name and a script suffix\n9999999999999999999999999999999999999999: unreadable-diff: some diff content could not be inspected\nsummary: 5 findings in 4 commits\n'
