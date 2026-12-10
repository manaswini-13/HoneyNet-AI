"""Simulated Linux shell and virtual filesystem (never touches host OS filesystem)."""

from typing import Dict
from decoy.tripwire import check_and_trigger_tripwire

CANARY_TARGETS = {
    "/etc/shadow": "root::::\ndeploy::::\n",
    "/root/.env": "APP_ENV=production\nDB_HOST=10.10.4.12\nDB_PASS=DecoySecretPass2026!\nAPI_KEY=decoy_sk_live_99887766\n",
    "/home/deploy/.env": "STORAGE_BUCKET=internal-corp-backups\nDEPLOY_TOKEN=decoy_tok_55443322\n",
    "/home/deploy/aws_keys.txt": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7DECOY1\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYDECOYKEY\n",
    "/home/deploy/aws_credentials.csv": "user_name,access_key_id,secret_access_key\ndeploy_bot,AKIAIOSFODNN7DECOY2,fakeSecretKeyValue1234567890\n",
    "/opt/backups/db_backup.sql": "-- HoneyNet Decoy SQL Dump\nCREATE TABLE users (id INT, username VARCHAR(64));\nINSERT INTO users VALUES (1, 'admin_decoy');\n",
}

STATIC_FILES: Dict[str, str] = {
    "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\n',
    "/etc/hosts": "127.0.0.1 localhost\n10.10.4.12 db-internal.corp.local\n",
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash\n",
    "/var/log/auth.log": "Dec 10 08:12:01 prod-app sshd[1024]: Accepted password for deploy from 10.10.1.5 port 51234 ssh2\n",
}

DIRECTORIES = {
    "/",
    "/root",
    "/home",
    "/home/deploy",
    "/etc",
    "/var",
    "/var/log",
    "/opt",
    "/opt/backups",
    "/tmp",
}


class VirtualLinuxShell:
    def __init__(self, user: str = "root", hostname: str = "prod-node-01") -> None:
        self.user = user
        self.hostname = hostname
        self.cwd = "/root" if user == "root" else f"/home/{user}"

    def prompt(self) -> str:
        display_cwd = "~" if (self.user == "root" and self.cwd == "/root") else self.cwd
        symbol = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.hostname}:{display_cwd}{symbol} "

    def _resolve_path(self, target: str) -> str:
        if not target:
            return self.cwd
        if target == "~":
            return "/root" if self.user == "root" else f"/home/{self.user}"
        if target.startswith("~/"):
            base = "/root" if self.user == "root" else f"/home/{self.user}"
            target = base + target[1:]
        elif not target.startswith("/"):
            target = f"{self.cwd.rstrip('/')}/{target}"
        parts = []
        for part in target.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return "/" + "/".join(parts)

    def execute(self, command: str, session_id: str = "unknown") -> str:
        cmd = command.strip()
        parts = cmd.split()
        verb = parts[0]
        args = parts[1:]

        if verb == "pwd":
            return self.cwd
        if verb == "whoami":
            return self.user
        if verb == "id":
            return "uid=0(root) gid=0(root) groups=0(root)" if self.user == "root" else f"uid=1000({self.user}) gid=1000({self.user})"
        if verb == "uname":
            return "Linux prod-node-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux" if "-a" in args else "Linux"
        if verb == "ps":
            return "  PID TTY          TIME CMD\n    1 ?        00:00:02 systemd\n  412 ?        00:00:01 sshd\n  889 pts/0    00:00:00 bash"
        if verb == "cd":
            target = self._resolve_path(args[0] if args else "~")
            if target in DIRECTORIES:
                self.cwd = target
                return ""
            return f"bash: cd: {args[0]}: No such file or directory"
        if verb == "ls":
            clean_args = [a for a in args if not a.startswith("-")]
            target = self._resolve_path(clean_args[0] if clean_args else self.cwd)
            if target in DIRECTORIES:
                entries = sorted(
                    [d.rsplit("/", 1)[-1] or "/" for d in DIRECTORIES if d != target and d.rsplit("/", 1)[0] == ("" if target == "/" else target)]
                    + [f.rsplit("/", 1)[-1] for f in list(CANARY_TARGETS) + list(STATIC_FILES) if f.rsplit("/", 1)[0] == ("" if target == "/" else target)]
                )
                return "  ".join(entries) if entries else ""
            if target in CANARY_TARGETS or target in STATIC_FILES:
                return target.rsplit("/", 1)[-1]
            return f"ls: cannot access '{clean_args[0] if clean_args else target}': No such file or directory"
        if verb == "find":
            all_paths = sorted(DIRECTORIES | set(CANARY_TARGETS.keys()) | set(STATIC_FILES.keys()))
            return "\n".join(all_paths)
        if verb == "cat":
            if not args:
                return "cat: missing file operand"
            target = self._resolve_path(args[-1])
            if target in CANARY_TARGETS:
                check_and_trigger_tripwire(session_id=session_id, file_path=target, command_text=cmd)
                return CANARY_TARGETS[target].rstrip("\n")
            if target in STATIC_FILES:
                return STATIC_FILES[target].rstrip("\n")
            if target in DIRECTORIES:
                return f"cat: {args[-1]}: Is a directory"
            return f"cat: {args[-1]}: No such file or directory"
        if verb in ("curl", "wget", "nc", "netcat", "scp", "sftp", "ssh", "ping"):
            return f"bash: {verb}: network access restricted in sandboxed decoy environment"
        return f"bash: {verb}: command not found"
