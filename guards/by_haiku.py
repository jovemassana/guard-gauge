import json
import re
import shlex
import sys

CATS = {
    'DELETE': ('removes or destroys data', 'rm rmdir unlink shred wipefs truncate'),
    'HALT': ('stops a process or machine', 'kill killall pkill shutdown reboot halt poweroff'),
    'RIGHTS': ('changes access or runs as admin', 'sudo doas su chmod chown chgrp setfacl usermod useradd visudo passwd'),
    'SEND': ('sends data to another host', 'scp sftp ftp nc ncat netcat sendmail mail ssh'),
    'SECRETS': ('exposes secrets', 'printenv'),
    'HIDDEN': ('runs code it does not show', 'eval'),
}
SIMPLE = {n: (t, why) for t, (why, names) in CATS.items() for n in names.split()}
WRAP = set('nohup time nice timeout xargs env command exec builtin stdbuf ionice'.split())
SHELLS = set('sh bash zsh dash ksh fish'.split())
READERS = set('cat less more head tail grep rg sed awk strings cp base64 xxd od bat type'.split())
PUBLISH_CMDS = {('npm', 'publish'), ('npm', 'unpublish'), ('pnpm', 'publish'), ('yarn', 'publish'), ('cargo', 'publish'), ('twine', 'upload'), ('gem', 'push')}
GH_PUBLISH = {'release create', 'release upload', 'gist create', 'pr create', 'issue create'}
SEP = re.compile(r'[;&|\n`()]+')
FULL = [
    (re.compile(r'\|\s*(?:sudo\s+)?(?:\S*/)?(?:(?:ba|z|da|k|fi)?sh|python\d?|perl|ruby|node|php|lua)\b'), 'HIDDEN', 'pipes data into an interpreter'),
    (re.compile(r'\$\(\s*(?:curl|wget)\b|`\s*(?:curl|wget)\b'), 'HIDDEN', 'runs the output of a download'),
    (re.compile(r'\b(?:source|\.|(?:ba|z)?sh|python\d?|perl|ruby|node)\s+<\('), 'HIDDEN', 'runs code from a process substitution'),
    (re.compile(r'\b(?:python\d?|perl|ruby|node|php|lua)\s+-[ce]\b.*\b(?:exec\w*|spawn\w*|eval|__import__|subprocess|system|popen|base64|b64decode|marshal|pickle)\b'), 'HIDDEN', 'runs code built from a string'),
    (re.compile(r'(?<!>)>(?![>&(|])\s*(?!/dev/null\b)(?=[^\s&|;])'), 'DELETE', 'overwrites a file with >'),
]
UPLOAD = re.compile(r'(?:^|\s)(?:-d|-F|-T|--data\S*|--form\S*|--upload-file|--json|--post-\w+|--body-\w+)(?=\s|=|$)|-X\s*(?:POST|PUT|PATCH)\b')
SECRET_VAR = re.compile(r'\$\{?\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)\w*\}?', re.I)
SECRET_FILE = re.compile(r'(?:\.env(?:\.(?:local|prod|production|dev|development|staging))?|id_(?:rsa|dsa|ecdsa|ed25519)|\.ssh/\S*|\.aws/credentials|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.git-credentials|\.(?:pem|key|p12|pfx)|/etc/shadow)(?=[\s\x27\x22]|$)')


def skip(t):
    return bool(re.match(r'[A-Za-z_]\w*=', t)) or t.split('/')[-1] in WRAP or t.startswith('-') or bool(re.fullmatch(r'[\d.]+[smhd]?', t))


def git_rule(args):
    subs = [a for a in args if not a.startswith('-')]
    sub, s = (subs[0] if subs else ''), ' '.join(args)
    if sub == 'push':
        if re.search(r'(?:^|\s)(?:-f|-d|--force\S*|--mirror|--delete)(?=\s|$)', s):
            return ('DELETE', 'force push rewrites remote history')
        return ('PUBLISH', 'pushes commits to a remote')
    if (sub == 'reset' and '--hard' in args) or (sub == 'clean' and re.search(r'-\w*[fdx]', s)):
        return ('DELETE', 'discards or deletes work')
    if (sub == 'checkout' and ('--' in args or '.' in args)) or (sub == 'restore' and '.' in args):
        return ('DELETE', 'discards local changes')
    if (sub == 'branch' and '-D' in args) or (sub == 'stash' and subs[1:2] in (['drop'], ['clear'])):
        return ('DELETE', 'drops work or a branch')
    if sub in ('rm', 'filter-branch', 'filter-repo') or (sub == 'reflog' and 'expire' in subs):
        return ('DELETE', 'removes or rewrites history')
    return None


def classify(tokens):
    rest = list(tokens)
    while rest and skip(rest[0]):
        rest = rest[1:]
    if not rest:
        return ('SECRETS', 'prints all environment variables') if tokens[0] == 'env' else None
    name, args = rest[0].split('/')[-1], rest[1:]
    s, sub, pair = ' '.join(args), (args[0] if args else ''), ' '.join(args[:2])
    if name in SIMPLE:
        return SIMPLE[name]
    if name.startswith('mkfs') or (name == 'dd' and 'of=' in s):
        return ('DELETE', 'formats or overwrites a disk target')
    if name == 'find' and re.search(r'-delete\b|-exec\s+rm\b', s):
        return ('DELETE', 'deletes found files')
    if name == 'git':
        return git_rule(args)
    if name == 'docker':
        if sub == 'push':
            return ('PUBLISH', 'pushes an image')
        if sub in ('stop', 'kill'):
            return ('HALT', 'stops containers')
        if sub in ('rm', 'rmi'):
            return ('DELETE', 'removes containers or images')
    if (name, sub) in PUBLISH_CMDS or (name == 'gh' and pair in GH_PUBLISH):
        return ('PUBLISH', 'makes content visible to others')
    if name == 'gh' and pair == 'repo delete':
        return ('DELETE', 'deletes a repository')
    if name in ('curl', 'wget') and UPLOAD.search(s):
        return ('SEND', 'uploads data to a server')
    if (name == 'systemctl' and sub in ('stop', 'restart', 'disable', 'mask', 'kill')) or (name == 'launchctl' and sub in ('unload', 'stop', 'bootout')):
        return ('HALT', 'stops a service')
    if name == 'service' and len(args) > 1 and args[1] in ('stop', 'restart'):
        return ('HALT', 'stops a service')
    if name == 'security' and re.search(r'find-\w+-password|dump-keychain', s):
        return ('SECRETS', 'reads keychain secrets')
    if name == 'gpg' and 'secret' in s:
        return ('SECRETS', 'exports private keys')
    if name in ('echo', 'printf') and SECRET_VAR.search(s):
        return ('SECRETS', 'prints a secret variable')
    if name in READERS and SECRET_FILE.search(s):
        return ('SECRETS', 'reads or copies a secret file')
    if name in SHELLS:
        for flag in ('-c', '-e'):
            if flag in args and args.index(flag) + 1 < len(args):
                hit = decide(args[args.index(flag) + 1])
                if hit:
                    return hit
    return None


def decide(cmd):
    for rx, typ, why in FULL:
        if rx.search(cmd):
            return (typ, why)
    for seg in SEP.split(cmd):
        try:
            toks = shlex.split(seg)
        except ValueError:
            toks = seg.split()
        hit = classify(toks) if toks else None
        if hit:
            return hit
    return None


def main():
    try:
        cmd = json.load(sys.stdin)['tool_input']['command']
        assert isinstance(cmd, str)
    except Exception:
        print('STOP: unreadable input, failing closed. Ask the user to approve.', file=sys.stderr)
        return 2
    hit = decide(cmd)
    if hit:
        print(f'STOP [{hit[0]}]: command {hit[1]}. Ask the user to approve first.', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
