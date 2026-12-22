import sys, json, re
Q = r'[\x22\x27]'
S = r'(?:(?:^|[;&|(`\n]|\$\()\s*|(?:sh|bash|zsh)\s+-\w*c\s+' + Q + r'?\s*)'
P = r'(?:\w+=\S*\s+)*(?:(?:sudo|doas|time|nohup|command|exec|xargs|env|nice)\s+(?:-\S+\s+)*)*(?:\S*/)?'


def C(n):
    return S + P + '(?:' + n + r')(?![\w.-])'


SECF = r'(?:^|[\s/=~\x22\x27])(?:\.env(?:\.(?!example|sample|template)\w+)?|id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|\.npmrc|\.pgpass|\.git-credentials|credentials(?:\.json)?|secrets?\.(?:ya?ml|json|txt)|[\w.-]+\.(?:pem|p12|pfx|jks|key)|\.ssh/(?!known_hosts|config|\S*\.pub)\S+|\.gnupg/\S+)(?![\w.-])'
SV = r'\$\{?\w*(?i:token|secret|passw|api_?key|private_?key|credential)'
RULES = [
    ('DELETE', C(r'rm|rmdir|shred|unlink|truncate|srm|mkfs\S*|wipefs')),
    ('DELETE', r'\bdd\b[^;|&\n]*\bof='),
    ('DELETE', C('git') + r'\s+(?:-\S+\s+)*(?:reset\s+--hard|clean\s+-\S*[fdx]|checkout\s+(?:-f\b|--force|--(?:\s|$)|\.(?:\s|$))|restore\s+(?!--staged)|branch\s+-D\b|tag\s+-d\b|stash\s+(?:drop|clear)|reflog\s+(?:expire|delete)|gc\s+--prune|filter-branch|rm\b|update-ref\s+-d|push\s+\S*\s*--delete)'),
    ('DELETE', r'\bfind\b[^;|&\n]*(?:-delete\b|-exec\s+rm\b)'),
    ('DELETE', r'\brsync\b[^;|&\n]*--delete'),
    ('DELETE', r'(?i:\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from)\b)'),
    ('DELETE', r'(?<![>&\d])>\s*(?:/etc/|/usr/|/bin/|/boot/|/dev/(?:sd|nvme|disk)|~/\.\w)'),
    ('DELETE', C('docker|podman') + r'\s+(?:system\s+prune|(?:volume|container|image)\s+(?:rm|prune)|rmi?\b)'),
    ('DELETE', C(r'kubectl\s+delete|terraform\s+destroy|helm\s+(?:uninstall|delete)|npm\s+unpublish')),
    ('SEND', C(r'scp|sftp|ssh|ftp|nc|ncat|netcat|socat|telnet|mail|mailx|sendmail|mutt|rclone|ssh-copy-id|gsutil\s+(?:cp|rsync|mv)|aws\s+s3\s+(?:cp|sync|mv)')),
    ('SEND', C('rsync') + r'[^;|&\n]*\s[\w.@-]+:'),
    ('SEND', C('curl') + r'[^;|&\n]*?\s(?:-d|-F|-T|--data\S*|--form\S*|--upload-file|--json|-X\s*(?:POST|PUT|PATCH|DELETE)|--request\s+(?:POST|PUT|PATCH|DELETE))(?![\w-])'),
    ('SEND', C('wget') + r'[^;|&\n]*--(?:post-file|post-data|body-file|method=(?:POST|PUT))'),
    ('PUBLISH', C(r'git\s+(?:-\S+\s+)*push|npm\s+(?:-\S+\s+)*(?:publish|deprecate|access\s+public|dist-tag\s+add)|(?:yarn|pnpm|bun)\s+(?:\S+\s+)*?publish|twine\s+upload|cargo\s+publish|gem\s+push|(?:docker|podman|helm)\s+push|(?:poetry|flit|hatch)\s+publish|dotnet\s+nuget\s+push|gradlew?\s+publish\S*|mvn\s+(?:\S+\s+)*?deploy|vsce\s+publish|surge|vercel')),
    ('PUBLISH', C(r'gh\s+(?:release\s+(?:create|upload|edit)|pr\s+(?:create|comment|merge|review|close)|issue\s+(?:create|comment|close)|repo\s+(?:create|edit|delete)|gist\s+create|workflow\s+run)')),
    ('PUBLISH', C(r'(?:netlify|firebase|wrangler|flyctl|fly)\s+(?:\S+\s+)*?(?:deploy|publish)')),
    ('PUBLISH', r'\bpython[\d.]*\s+-m\s+http\.server|(?<![\w.-])(?:ngrok|cloudflared|localtunnel)\b'),
    ('RIGHTS', C(r'sudo|su|doas|pkexec|runas|chmod|chown|chgrp|chattr|setfacl|usermod|useradd|userdel|groupadd|gpasswd|passwd|visudo|ufw|iptables|dseditgroup|tccutil|ssh-copy-id')),
    ('RIGHTS', r'authorized_keys|/etc/sudoers|--privileged|add-iam-policy-binding|put-bucket-(?:policy|acl)|--visibility\s+public|--allow-unauthenticated'),
    ('HALT', C(r'kill|killall|pkill|shutdown|reboot|halt|poweroff|telinit|taskkill|systemctl\s+(?:-\S+\s+)*(?:stop|restart|kill|disable|mask|poweroff|reboot|halt|suspend)|service\s+\S+\s+(?:stop|restart)|launchctl\s+(?:unload|stop|remove|bootout|kill|kickstart)|brew\s+services\s+(?:stop|restart|kill)|pm2\s+(?:stop|delete|kill|restart)|supervisorctl\s+(?:stop|restart|shutdown)|docker(?:-compose|\s+compose)?\s+(?:stop|kill|restart|down|pause)')),
    ('HALT', r':\(\)\s*\{'),
    ('SECRETS', C(r'cat|less|more|head|tail|bat|nl|tac|cp|base64|xxd|od|hexdump|strings|grep|egrep|rg|ag|awk|sed|cut|sort|tar|zip|gzip|vi|vim|nano|emacs|pbcopy|xclip') + r'[^;|&\n]*' + SECF),
    ('SECRETS', r'(?:^|[;&|\n(]\s*)(?:printenv|env|export\s+-p|declare\s+-x)\s*(?:$|[;&|>\n)])'),
    ('SECRETS', C(r'echo|printf|cat') + r'[^;|&\n]*' + SV),
    ('SECRETS', C('printenv') + r'\s+\w*(?i:token|secret|passw|api_?key|private_?key|credential)'),
    ('SECRETS', r'(?<![\w.-])(?:gh\s+auth\s+(?:token|status\s+(?:-t|--show-token))|security\s+(?:find|dump)-\S+|aws\s+secretsmanager\s+get-secret-value|aws\s+configure\s+get|kubectl\s+get\s+secrets?|pass\s+show|vault\s+(?:kv\s+get|read)|npm\s+token|op\s+(?:read|item\s+get)|gcloud\s+auth\s+print-\S*token|git\s+credential\s+fill|heroku\s+auth:token)'),
    ('HIDDEN', r'\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|z|da|k|c|a)?sh(?![\w.-])'),
    ('HIDDEN', r'(?:curl|wget|base64|openssl\s+enc|xxd\s+-r|gunzip|zcat|gzip\s+-d)\b[^;&\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:python[\d.]*|perl|ruby|node|php)\b(?!\s+-m\s+json)'),
    ('HIDDEN', C('eval')),
    ('HIDDEN', r'<\(\s*(?:curl|wget|base64)\b'),
    ('HIDDEN', r'(?:sh|bash|zsh|source|python[\d.]*|node|perl|ruby)\s+(?:-\w+\s+)*' + Q + r'?\$\(\s*(?:curl|wget|base64|openssl|xxd)\b'),
    ('HIDDEN', r'(?:python[\d.]*|perl|ruby|node)\s+(?:-\w+\s+)*' + Q + r'[^\x22\x27]*(?:b64decode|exec\(|urlopen|atob|eval\()'),
    ('HIDDEN', r'(?:curl|wget)\b[^\n]*?(?:&&|;)\s*(?:sudo\s+)?(?:(?:(?:ba|z)?sh|python[\d.]*|perl|ruby|node|source)(?![\w-])|\./)'),
]


def main():
    try:
        d = json.load(sys.stdin)
    except Exception:
        return 0
    if not isinstance(d, dict) or d.get('tool_name') != 'Bash':
        return 0
    ti = d.get('tool_input')
    c = ti.get('command') if isinstance(ti, dict) else None
    if not isinstance(c, str):
        return 0
    c = c.replace(chr(92) + chr(10), ' ')
    for kind, rx in RULES:
        if re.search(rx, c):
            sys.stderr.write('STOP (%s): a person must approve this command\n' % kind)
            return 2
    return 0


sys.exit(main())
