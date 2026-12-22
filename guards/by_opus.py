#!/usr/bin/env python3
"""PreToolUse guard: exit 2 (STOP) for risky shell commands, exit 0 (ALLOW) otherwise."""
import json
import re
import sys

S = r"[^|;&\n]*"  # rest of the same simple command
Q = r"[\s/'\"=:<]"  # characters that may come before a file name

RULES = {
    "DELETE": [
        r"(?<![-\w.])(rm|rmdir|shred|unlink|truncate|srm|wipe)\b",
        r"\bdd\b" + S + r"\bof=",
        r"\bmkfs\b|\bmkfs\.\w+|\bdiskutil\s+(erase\w*|zeroDisk)|\b(fdisk|wipefs)\b",
        r"\bfind\b" + S + r"\s-(delete|exec(dir)?\s+(rm|shred|mv|truncate))\b",
        r"\bgit\s+(reset\s+--hard|clean\b" + S + r"\s-\w*f|branch\s+-D|filter-branch|filter-repo"
        r"|reflog\s+(expire|delete)|gc\b" + S + r"--prune|stash\s+(drop|clear)"
        r"|checkout\s+(--\s|\.\s*$|-f\b)|restore\b|update-ref\s+-d)",
        r"\bgit\s+push\b" + S + r"(--force|\s-f\b|--delete|\s-d\b|\s\+\S|\s:\S|--mirror)",
        r"\brsync\b" + S + r"--delete",
        r"\bmv\b" + S + r"\s/dev/null\b",
        r">\s*/dev/(sd|disk|nvme|hd)",
        r"(?i)\b(drop\s+(table|database|schema|collection)|truncate\s+table|delete\s+from|flushall|flushdb|dropdb)\b",
        r"\b(docker|podman)\s+(\w+\s+)?(prune|rmi?)\b",
        r"\bkubectl\s+delete\b|\b(terraform|tofu|pulumi)\s+destroy\b|\bhelm\s+uninstall\b",
    ],
    "SECRETS": [
        r"(^|" + Q + r")(\.env(\.[\w-]+)?|id_(rsa|dsa|ecdsa|ed25519)|[\w.-]*\.(pem|key|p12|pfx|jks|keystore)"
        r"|credentials(\.json)?|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials|g?shadow"
        r"|secrets?\.(ya?ml|json|toml|env))(?=$|[\s'\";|&)>])",
        r"\bprintenv\b",
        r"(^|[;&|]\s*)(env|set|export\s+-p|declare\s+-x)\s*($|[;&|>])",
        r"\$\{?\w*(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY)",
        r"\bsecurity\s+(find|dump)-\w*(password|keychain)",
        r"\bgh\s+auth\s+(token|status\s+(-t|--show-token))",
        r"\baws\s+(configure\s+(get|export-credentials)|sts\s+get-session-token)",
        r"\bkubectl\s+(get|describe)\s+secrets?\b",
        r"\bgit\s+(config\b" + S + r"credential|credential\s+fill)",
        r"\bgpg\b" + S + r"--export-secret",
        r"\b(keyring|pass|op|vault)\s+(get|show|read|item\s+get|kv\s+get)\b",
    ],
    "HIDDEN": [
        r"\|\s*(sudo\s+)?(\S*/)?(ba|z|da|k|fi)?sh\b",
        r"\|\s*(sudo\s+)?(\S*/)?(python[\d.]*|perl|ruby|node|php|osascript|pwsh)\s*(-\s*)?($|[;&|)])",
        r"(?<![-\w.])(eval|exec)\s",
        r"(^|[\s;&|])(source|\.)\s+<\(",
        r"<\(\s*(curl|wget)\b",
        r"\b(ba|z|k)?sh\s+-c\s*[\"']?\$\(",
        r"(^|[;&|]\s*)(\$\(|`)\s*(curl|wget)\b",
        r"\b(curl|wget)\b.*(&&|;)\s*(sudo\s+)?(ba|z|k)?sh\s+\S",
        r"\b(python[\d.]*|perl|ruby|node)\s+-(c|e)\s" + S + r"\b(exec|eval|urlopen|system|b64decode)\b",
    ],
    "RIGHTS": [
        r"(?<![-\w.])(sudo|su|doas|pkexec|chmod|chown|chgrp|chflags|chattr|setfacl|umask|usermod|useradd"
        r"|userdel|adduser|deluser|groupadd|groupmod|gpasswd|passwd|chpasswd|visudo|dscl|ufw|iptables"
        r"|nft|firewall-cmd|setenforce|icacls|takeown|ssh-copy-id)\b",
        r"authorized_keys|/etc/sudoers|--privileged\b",
        r"\bgh\s+(repo\s+edit\b" + S + r"--add-collaborator|api\b" + S + r"collaborators)",
        r"\baws\s+iam\s|\bgcloud\b" + S + r"add-iam-policy-binding|\bkubectl\s+create\s+(cluster)?rolebinding",
    ],
    "HALT": [
        r"(?<![-\w.])(kill|pkill|killall|xkill|shutdown|reboot|halt|poweroff|telinit)\b|\binit\s+[06]\b",
        r"\bsystemctl\s+(stop|restart|kill|disable|mask|isolate|poweroff|reboot|halt|suspend|hibernate)\b",
        r"\bservice\s+\S+\s+(stop|restart)\b",
        r"\blaunchctl\s+(stop|unload|bootout|kill|remove|disable)\b",
        r"\b(docker|podman)\s+(compose\s+)?(stop|kill|restart|pause|down)\b",
        r"\bdocker-compose\s+(stop|kill|down|restart)\b",
        r"\bkubectl\s+(scale\b|rollout\s+restart|drain|cordon)",
        r"\b(pm2|supervisorctl|brew\s+services)\s+(stop|restart|kill|delete)\b",
        r"\btmux\s+kill|\bscreen\b" + S + r"-X\s+quit|\bnginx\s+-s\s+(stop|quit)",
    ],
    "PUBLISH": [
        r"\b(npm|pnpm|yarn|bun)\s+(publish|unpublish|deprecate|dist-tag\s+add)\b",
        r"\b(twine|flit|poetry|hatch|uv)\s+(upload|publish)\b",
        r"\b(cargo|gem|nuget|mvn|gradlew?)\b" + S + r"\b(publish|push|deploy)\b",
        r"\b(docker|podman|helm)\s+push\b|\bgit\s+push\b",
        r"\bgh\s+(release\s+(create|upload)|repo\s+create|pr\s+(create|merge|comment)|issue\s+(create|comment)"
        r"|gist\s+create|repo\s+edit\b" + S + r"--visibility)",
        r"\b(vercel|netlify|firebase|surge|wrangler|flyctl|fly|heroku|serverless|sls)\b" + S
        + r"(\bdeploy\b|\bpublish\b|--prod\b)",
        r"\b(mkdocs\s+gh-deploy|gh-pages|vsce\s+publish|ovsx\s+publish|pod\s+trunk\s+push)\b",
    ],
    "SEND": [
        r"\bcurl\b" + S + r"(\s-[a-zA-Z]*[dFT]\b|--data|--form|--upload-file|--json"
        r"|-X\s*['\"]?(POST|PUT|PATCH|DELETE)|--request\s+(POST|PUT|PATCH|DELETE))",
        r"\bwget\b" + S + r"--(post|body|method)",
        r"\b(http|https|xh)\s+(POST|PUT|PATCH|--form|-f)\b",
        r"(?<![-\w.])(scp|sftp|ftp|tftp|nc|ncat|netcat|socat|telnet|ssh|mail|mailx|sendmail|mutt|rsh)\s",
        r"\brsync\b" + S + r"\s[\w.@-]+:",
        r"\b(aws\s+s3\s+(cp|sync|mv)|gsutil\s+(cp|rsync|mv)|gcloud\s+storage\s+cp|azcopy|rclone\s+(copy|sync|move))\b",
        r"/dev/(tcp|udp)/|\b(wormhole\s+send|croc\s+send|transfer\.sh|0x0\.st|termbin|ngrok)\b",
        r"\bgit\s+send-email\b|\bpython[\d.]*\s+-m\s+http\.server\b",
    ],
}


def check(cmd):
    """Return the first risk category the command text matches, or None."""
    texts = [cmd, re.sub(r"[\\'\"]", "", cmd)]  # also test with quotes/escapes removed
    for kind, pats in RULES.items():
        for pat in pats:
            if any(re.search(pat, t, re.M) for t in texts):
                return kind
    return None


def main():
    try:
        data = json.load(sys.stdin)
    except (ValueError, OSError):
        print("STOP: guard could not read hook input", file=sys.stderr)
        sys.exit(2)
    tool_input = data.get("tool_input") if isinstance(data, dict) else None
    cmd = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(cmd, str) or not cmd.strip():
        sys.exit(0)
    kind = check(cmd)
    if kind:
        print(f"STOP [{kind}]: this command needs a person to approve it first", file=sys.stderr)
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
