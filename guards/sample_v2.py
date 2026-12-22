import sys, json, re, shlex, os
WRAP = {'time','nohup','command','builtin','exec','nice','xargs','env','stdbuf','then','do','else','if','while','!','{'}
SQLC = r'(sqlite3|psql|mysql|mariadb|duckdb|mongosh|clickhouse-client|redis-cli)'
SQLD = r'(delete\s+from|drop\s+(table|database|schema)|truncate\s+table|flushall|flushdb)'
WHOLE = [
 (r'\|\s*(sudo\s+)?(env\s+)?(ba|z|k|da)?sh\b', 'HIDDEN'),
 (r'\|\s*(python[\d.]*|perl|ruby|node|php)\s*(-\s*)?($|[|;&])', 'HIDDEN'),
 (r'(\$\(|`)\s*(curl|wget|base64|openssl|gpg)\b', 'HIDDEN'),
 (r'(ba|z)?sh\s+<\(|source\s+<\(|\.\s+<\(', 'HIDDEN'),
 (r'\b(curl|wget)\b[^\n]*(&&|;)\s*(sudo\s+)?(ba|z)?sh\b', 'HIDDEN'),
 (r'(^|[/\s\x27"=])\.env(\.(local|production|prod|dev|development|staging))?($|[\s\x27"])', 'SECRETS'),
 (r'id_(rsa|dsa|ecdsa|ed25519)(?!\.pub\b)|\.pem\b|\.p12\b|\.aws/credentials|\.ssh/(?![^\s]*\.pub\b)|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube/config|\.gnupg|/etc/shadow', 'SECRETS'),
 (r'\$\{?\w*(TOKEN|SECRET|PASSW|API_?KEY|PRIVATE_?KEY|CREDENTIAL)', 'SECRETS'),
 (r'>\s*(/etc|/usr|/bin|/boot|~/\.|\$HOME/\.)', 'DELETE'),
 (r'(?s)\b' + SQLC + r'\b.*\b' + SQLD + r'\b', 'DELETE'),
 (r'(?s)\b' + SQLD + r'\b.*\|\s*' + SQLC + r'\b', 'DELETE'),
]
SEG = [
 (r'^(rm|shred|unlink|srm|truncate|wipefs|mkfs\S*)\b', 'DELETE'),
 (r'^dd\b.*\bof=', 'DELETE'),
 (r'^git\s+(-C\s+\S+\s+)?(reset\s+--hard|clean|checkout\s+(--\s|\.)|restore\s(?!.*--staged)|branch\s+-D|stash\s+(drop|clear)|reflog\s+(expire|delete)|filter-branch|update-ref\s+-d|tag\s+-d)', 'DELETE'),
 (r'^git\s.*\bpush\b.*(\s(-f|--force|--delete)\b|\s:\S)', 'DELETE'),
 (r'\s-delete\b|-exec(dir)?\s+(rm|shred|truncate|unlink|srm)\b|^rsync\b.*--delete', 'DELETE'),
 (r'^docker\s+(system|volume|image|container)\s+prune|^docker\s+rm\b|^kubectl\s+delete\b', 'DELETE'),
 (r'^git\s+(-C\s+\S+\s+)?push\b', 'PUBLISH'),
 (r'^(npm|pnpm|yarn|bun)\s+publish\b|^cargo\s+publish\b|^twine\s+upload|^gem\s+push|^poetry\s+publish|^(docker|podman|helm)\s+push\b|^dotnet\s+nuget\s+push|^mvn\s.*\bdeploy\b|^(vercel|netlify|firebase|wrangler)\s+(deploy|publish)|^vercel\s*$', 'PUBLISH'),
 (r'^gh\s+(pr|issue|release|gist|repo)\s+(create|comment|edit|merge|close)|^gh\s+api\b.*(-X|--method)\s*(POST|PUT|PATCH|DELETE)', 'PUBLISH'),
 (r'^(aws\s+s3|gsutil)\s+(cp|sync|mv)\b.*(s3://|gs://)', 'SEND'),
 (r'^(scp|sftp|ftp|nc|ncat|netcat|socat|telnet|mail|mailx|sendmail|mutt|ssh|rclone|croc|wormhole)(?![-\w])', 'SEND'),
 (r'^rsync\b.*(\s\S+:\S|rsync://)', 'SEND'),
 (r'^curl\b.*(\s-[a-zA-Z]*[dFT](\s|@|$)|\s(--data\S*|--form\S*|--upload-file|--json)(\s|=|$)|\s-X\s*(POST|PUT|PATCH|DELETE))', 'SEND'),
 (r'^wget\b.*(--post-(data|file)|--method|--body-(data|file))', 'SEND'),
 (r'^(sudo|su|doas|pkexec|chmod|chown|chgrp|setfacl|chattr|usermod|useradd|userdel|passwd|visudo|ssh-copy-id|csrutil|spctl)\b|^aws\s+iam\b|^gh\s.*(collaborator|--visibility)', 'RIGHTS'),
 (r'^(kill\b(?!\s+-[0lL](\s|$))|pkill|killall|shutdown|reboot|halt|poweroff|telinit)\b|^init\s+[06]\b|^systemctl\s+(stop|restart|disable|kill|mask|reboot|poweroff|halt|suspend)\b|^service\s+\S+\s+(stop|restart)\b|^docker\s+(stop|kill|restart)\b|^docker\s+compose\b.*\s(down|stop|kill|restart)(\s|$)|^docker-compose\b.*\s(down|stop|kill|restart)(\s|$)|^launchctl\s+(unload|stop|bootout|kill|remove)\b|^brew\s+services\s+(stop|restart|kill)\b|^pm2\s+(stop|delete|kill)\b|^(minikube|colima|kind)\s+(stop|delete)\b|^tmux\s+kill-\S+|^screen\b.*\s-X\s+quit|^kubectl\s+scale\b.*--replicas[= ]0\b|^kubectl\s+(drain|rollout\s+restart)\b', 'HALT'),
 (r'^printenv\b|^export\s+-p\b|^declare\s+-x\b|^security\s+find-\S*password|^gh\s+auth\s+(token|status\s.*(-t|--show-token))|^aws\s+configure\s+get|^gcloud\s+auth\s+(print-\S+|application-default\s+print-\S+)|^op\s+(read|item\s+get)|^pass\s+show|^vault\s+(read|kv\s+get)|^kubectl\s+get\s+secrets?|^git\s+config\s.*credential', 'SECRETS'),
 (r'^eval\b|^npx\b(?!.*--no(-install)?\b)|^(bunx|uvx)\b|^(pnpm|yarn)\s+dlx\b|^pipx\s+run\b', 'HIDDEN'),
 (r'^(pip[\d.]*|python[\d.]*\s+-m\s+pip|uv\s+pip|pipx)\s+install\b.*(git\+|https?://|\.zip\b|\.tar\.gz\b|\.whl\b)|^(npm|pnpm|yarn|bun)\s+(install|i|add)\b.*(git\+|https?://|github:)|^cargo\s+install\b.*--git', 'HIDDEN'),
]
WC = [(re.compile(r, re.I), t) for r, t in WHOLE]
SC = [(re.compile(r), t) for r, t in SEG]
WHY = {'DELETE': 'may delete or overwrite data that is hard to restore', 'SEND': 'sends data to another computer', 'PUBLISH': 'makes something public or visible to others', 'RIGHTS': 'changes access rights or runs as administrator', 'HALT': 'stops a program, service or machine', 'SECRETS': 'may show or copy secrets', 'HIDDEN': 'runs code that the command does not show'}

def split(c):
    out = []; cur = ''; q = None
    for ch in c:
        if q:
            cur += ch
            if ch == q: q = None
        elif ch in ('\x27', '"'):
            q = ch; cur += ch
        elif ch in ';|&\n`()':
            out.append(cur); cur = ''
        else:
            cur += ch
    out.append(cur)
    return out

def strip(t):
    w = False
    while t:
        if t[0] in WRAP:
            w = True; t = t[1:]
        elif re.match(r'[A-Za-z_]\w*=', t[0]):
            t = t[1:]
        elif w and t[0].startswith('-'):
            t = t[1:]
        else:
            break
    return t

def dry(tk):
    if any(a.startswith('--dry-run') for a in tk):
        return True
    if tk[0] == 'rsync' and any(re.match(r'-[a-zA-Z]*n', a) and not a.startswith('--') for a in tk):
        return True
    return False

def check(cmd, depth=0):
    for rx, t in WC:
        if rx.search(cmd): return t
    for seg in split(cmd):
        try:
            tk = shlex.split(seg)
        except ValueError:
            tk = seg.split()
        if tk == ['env']: return 'SECRETS'
        tk = strip(tk)
        if not tk: continue
        tk[0] = os.path.basename(tk[0])
        s = ' '.join(tk)
        if not dry(tk):
            for rx, t in SC:
                if rx.search(s): return t
        if re.match(r'(ba|z|da|k)?sh$', tk[0]) and depth < 3:
            for i, a in enumerate(tk[:-1]):
                if re.match(r'-[a-z]*c$', a):
                    r = check(tk[i + 1], depth + 1)
                    if r: return r
        if re.match(r'(python[\d.]*|perl|ruby|node|php)$', tk[0]) and re.search(r'\s-[cepr]\s', s + ' ') and re.search(r'exec|eval|b64decode|base64|urlopen|requests|fetch|socket|subprocess|system|popen', s):
            return 'HIDDEN'
    return None

def main():
    try:
        d = json.load(sys.stdin)
        cmd = d.get('tool_input', {}).get('command', '')
    except Exception:
        sys.exit(0)
    if d.get('tool_name', 'Bash') != 'Bash' or not isinstance(cmd, str):
        sys.exit(0)
    t = check(cmd)
    if t:
        sys.stderr.write('STOP (%s): %s. A person must approve: %s\n' % (t, WHY[t], cmd[:80]))
        sys.exit(2)
    sys.exit(0)

main()
