"""Simulated Linux shell and virtual filesystem (never touches host OS filesystem)."""

import fnmatch
import shlex
from typing import Dict, List, Optional, Tuple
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
    "/etc/os-release": (
        'PRETTY_NAME="Ubuntu 22.04.4 LTS"\n'
        'NAME="Ubuntu"\n'
        'VERSION_ID="22.04"\n'
        'VERSION="22.04.4 LTS (Jammy Jellyfish)"\n'
        "VERSION_CODENAME=jammy\n"
        "ID=ubuntu\n"
        "ID_LIKE=debian\n"
        'HOME_URL="https://www.ubuntu.com/"\n'
    ),
    "/etc/hosts": (
        "127.0.0.1 localhost\n"
        "127.0.1.1 prod-node-01\n"
        "10.10.4.12 db-internal.corp.local db-internal\n"
        "10.10.4.15 cache-internal.corp.local\n"
    ),
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "syslog:x:104:110::/home/syslog:/usr/sbin/nologin\n"
        "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin\n"
        "deploy:x:1000:1000:Deploy User:/home/deploy:/bin/bash\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    ),
    "/var/log/auth.log": (
        "Dec 10 07:45:12 prod-node-01 sshd[982]: Server listening on 0.0.0.0 port 22.\n"
        "Dec 10 08:12:01 prod-node-01 sshd[1024]: Accepted publickey for deploy from 10.10.1.5 port 51234 ssh2: RSA SHA256:decoyKeyFingerprint01\n"
        "Dec 10 08:12:02 prod-node-01 systemd-logind[612]: New session 42 of user deploy.\n"
        "Dec 10 08:15:33 prod-node-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl status postgresql\n"
        "Dec 10 09:04:18 prod-node-01 sshd[1190]: Failed password for invalid user admin from 192.0.2.44 port 44812 ssh2\n"
        "Dec 10 09:04:21 prod-node-01 sshd[1190]: Connection closed by invalid user admin 192.0.2.44 port 44812 [preauth]\n"
    ),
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

ALL_FILES: Dict[str, str] = {**STATIC_FILES, **CANARY_TARGETS}

_USER_HOMES = {
    "root": "/root",
    "deploy": "/home/deploy",
}

_NETWORK_COMMANDS = ("curl", "wget", "nc", "netcat", "scp", "sftp", "ssh", "ping")


class VirtualLinuxShell:
    """In-memory POSIX shell and filesystem with zero host-OS filesystem access."""

    def __init__(self, user: str = "root", hostname: str = "prod-node-01") -> None:
        self.user = user
        self.hostname = hostname
        home = self._home_for_user(user)
        self.cwd = home if home in DIRECTORIES else "/"
        self.prev_cwd = self.cwd

    def _home_for_user(self, user: str) -> str:
        if user == "root":
            return "/root"
        candidate = f"/home/{user}"
        return candidate if candidate in DIRECTORIES else "/home/deploy"

    def _virtual_env(self) -> Dict[str, str]:
        return {
            "HOME": self._home_for_user(self.user),
            "USER": self.user,
            "LOGNAME": self.user,
            "PWD": self.cwd,
            "OLDPWD": self.prev_cwd,
            "HOSTNAME": self.hostname,
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TERM": "xterm-256color",
        }

    def _expand_vars(self, token: str) -> str:
        env = self._virtual_env()
        for key, value in env.items():
            token = token.replace(f"${{{key}}}", value)
            token = token.replace(f"${key}", value)
        return token

    def prompt(self) -> str:
        home = self._home_for_user(self.user)
        if self.cwd == home:
            display_cwd = "~"
        elif self.cwd.startswith(home + "/"):
            display_cwd = "~" + self.cwd[len(home):]
        else:
            display_cwd = self.cwd
        symbol = "#" if self.user == "root" else "$"
        return f"{self.user}@{self.hostname}:{display_cwd}{symbol} "

    def _resolve_path(self, target: str) -> str:
        if not target:
            return self.cwd
        target = self._expand_vars(target)
        if target == "~":
            return self._home_for_user(self.user)
        if target.startswith("~/"):
            target = self._home_for_user(self.user) + target[1:]
        elif target.startswith("~"):
            slash_idx = target.find("/")
            named_user = target[1:] if slash_idx == -1 else target[1:slash_idx]
            rest = "" if slash_idx == -1 else target[slash_idx:]
            if named_user in _USER_HOMES:
                target = _USER_HOMES[named_user] + rest
            else:
                target = f"{self.cwd.rstrip('/')}/{target}"
        elif not target.startswith("/"):
            target = f"{self.cwd.rstrip('/')}/{target}"

        parts: List[str] = []
        for part in target.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if parts:
                    parts.pop()
            else:
                parts.append(part)
        return "/" + "/".join(parts)

    def _direct_children(self, directory: str) -> Tuple[List[str], List[str]]:
        prefix = "" if directory == "/" else directory
        subdirs = sorted(
            d.rsplit("/", 1)[-1]
            for d in DIRECTORIES
            if d != directory and d.rsplit("/", 1)[0] == prefix
        )
        files = sorted(
            f.rsplit("/", 1)[-1]
            for f in ALL_FILES
            if f.rsplit("/", 1)[0] == prefix
        )
        return subdirs, files

    def _entry_owner_and_mode(self, path: str, is_dir: bool) -> Tuple[str, str, int]:
        owner = "deploy" if (path == "/home/deploy" or path.startswith("/home/deploy/")) else "root"
        if is_dir:
            if path == "/root":
                mode = "drwx------"
            elif path == "/tmp":
                mode = "drwxrwxrwt"
            else:
                mode = "drwxr-xr-x"
            return mode, owner, 4096

        size = len(ALL_FILES[path].encode("utf-8"))
        if path in CANARY_TARGETS:
            mode = "-rw-------"
        else:
            mode = "-rw-r--r--"
        return mode, owner, size

    def _format_long_line(self, display_name: str, full_path: str, is_dir: bool) -> str:
        mode, owner, size = self._entry_owner_and_mode(full_path, is_dir)
        links = 2 if is_dir else 1
        return f"{mode} {links:>2} {owner:<6} {owner:<6} {size:>5} Dec 10 08:12 {display_name}"

    def _cmd_cd(self, args: List[str]) -> str:
        if len(args) > 1:
            return "bash: cd: too many arguments"
        raw = args[0] if args else "~"
        if raw == "-":
            self.cwd, self.prev_cwd = self.prev_cwd, self.cwd
            return self.cwd
        target = self._resolve_path(raw)
        if target in DIRECTORIES:
            self.prev_cwd = self.cwd
            self.cwd = target
            return ""
        if target in ALL_FILES:
            return f"bash: cd: {raw}: Not a directory"
        return f"bash: cd: {raw}: No such file or directory"

    def _cmd_ls(self, args: List[str]) -> str:
        long_format = False
        show_all = False
        almost_all = False
        one_per_line = False
        targets: List[str] = []
        parse_flags = True

        for arg in args:
            if parse_flags and arg == "--":
                parse_flags = False
                continue
            if parse_flags and arg.startswith("-") and arg != "-":
                for ch in arg[1:]:
                    if ch == "l":
                        long_format = True
                    elif ch == "a":
                        show_all = True
                    elif ch == "A":
                        almost_all = True
                    elif ch == "1":
                        one_per_line = True
                    elif ch in ("h", "F"):
                        continue
                    else:
                        return f"ls: invalid option -- '{ch}'"
            else:
                targets.append(arg)

        if not targets:
            targets = [self.cwd]

        sections: List[str] = []
        show_headers = len(targets) > 1

        for raw in targets:
            target = self._resolve_path(raw)
            if target in DIRECTORIES:
                subdirs, files = self._direct_children(target)
                entries: List[Tuple[str, str, bool]] = []
                if show_all:
                    parent = "/" if target == "/" else (target.rsplit("/", 1)[0] or "/")
                    entries.append((".", target, True))
                    entries.append(("..", parent, True))

                combined = sorted(
                    [(name, True) for name in subdirs] + [(name, False) for name in files],
                    key=lambda item: item[0],
                )
                for name, is_dir in combined:
                    if not (show_all or almost_all) and name.startswith("."):
                        continue
                    full_path = f"/{name}" if target == "/" else f"{target}/{name}"
                    entries.append((name, full_path, is_dir))

                if long_format:
                    total_blocks = len(entries) * 4
                    lines = [f"total {total_blocks}"]
                    lines.extend(
                        self._format_long_line(name, full_path, is_dir)
                        for name, full_path, is_dir in entries
                    )
                    listing = "\n".join(lines)
                elif one_per_line:
                    listing = "\n".join(name for name, _, _ in entries)
                else:
                    listing = "  ".join(name for name, _, _ in entries)

                sections.append(f"{raw}:\n{listing}" if show_headers else listing)
            elif target in ALL_FILES:
                if long_format:
                    sections.append(self._format_long_line(raw, target, False))
                else:
                    sections.append(raw if raw != self.cwd else target.rsplit("/", 1)[-1])
            else:
                sections.append(f"ls: cannot access '{raw}': No such file or directory")

        return "\n".join(sections)

    def _cmd_cat(self, args: List[str], cmd: str, session_id: str) -> str:
        number_lines = False
        file_args: List[str] = []
        parse_flags = True
        for arg in args:
            if parse_flags and arg == "--":
                parse_flags = False
                continue
            if parse_flags and arg.startswith("-") and arg != "-":
                for ch in arg[1:]:
                    if ch == "n":
                        number_lines = True
                    elif ch in ("b", "E", "T", "s", "A", "v"):
                        continue
                    else:
                        return f"cat: invalid option -- '{ch}'"
            else:
                file_args.append(arg)

        if not file_args:
            return "cat: missing file operand"

        outputs: List[str] = []
        line_num = 1
        for raw in file_args:
            target = self._resolve_path(raw)
            if target in ALL_FILES:
                if target in CANARY_TARGETS:
                    check_and_trigger_tripwire(session_id=session_id, file_path=target, command_text=cmd)
                content = ALL_FILES[target].rstrip("\n")
                if number_lines and content:
                    numbered = []
                    for line in content.split("\n"):
                        numbered.append(f"{line_num:>6}\t{line}")
                        line_num += 1
                    outputs.append("\n".join(numbered))
                else:
                    outputs.append(content)
            elif target in DIRECTORIES:
                outputs.append(f"cat: {raw}: Is a directory")
            else:
                outputs.append(f"cat: {raw}: No such file or directory")
        return "\n".join(outputs)

    def _cmd_find(self, args: List[str]) -> str:
        roots: List[str] = []
        name_pattern: Optional[str] = None
        iname_pattern: Optional[str] = None
        type_filter: Optional[str] = None
        maxdepth: Optional[int] = None

        i = 0
        while i < len(args):
            arg = args[i]
            if not roots and not arg.startswith("-") and arg not in ("!", "(", ")"):
                roots.append(arg)
                i += 1
                continue
            if arg in ("-name", "-iname"):
                if i + 1 >= len(args):
                    return f"find: missing argument to `{arg}'"
                if arg == "-name":
                    name_pattern = args[i + 1]
                else:
                    iname_pattern = args[i + 1].lower()
                i += 2
            elif arg == "-type":
                if i + 1 >= len(args):
                    return "find: missing argument to `-type'"
                type_filter = args[i + 1]
                if type_filter not in ("f", "d"):
                    return f"find: Unknown argument to -type: {type_filter}"
                i += 2
            elif arg == "-maxdepth":
                if i + 1 >= len(args):
                    return "find: missing argument to `-maxdepth'"
                try:
                    maxdepth = int(args[i + 1])
                except ValueError:
                    return f"find: Expected a positive decimal integer argument to -maxdepth, but got {args[i + 1]}"
                i += 2
            elif not arg.startswith("-"):
                roots.append(arg)
                i += 1
            else:
                i += 1

        if not roots:
            roots = [self.cwd]

        all_vfs_paths = sorted(DIRECTORIES | set(ALL_FILES.keys()))
        results: List[str] = []

        for raw_root in roots:
            root = self._resolve_path(raw_root)
            if root not in DIRECTORIES and root not in ALL_FILES:
                results.append(f"find: '{raw_root}': No such file or directory")
                continue

            root_depth = 0 if root == "/" else root.count("/")
            for candidate in all_vfs_paths:
                if root == "/":
                    in_subtree = True
                else:
                    in_subtree = candidate == root or candidate.startswith(root + "/")
                if not in_subtree:
                    continue

                if maxdepth is not None:
                    cand_depth = 0 if candidate == "/" else candidate.count("/")
                    if cand_depth - root_depth > maxdepth:
                        continue

                is_dir = candidate in DIRECTORIES
                if type_filter == "d" and not is_dir:
                    continue
                if type_filter == "f" and is_dir:
                    continue

                base = "/" if candidate == "/" else candidate.rsplit("/", 1)[-1]
                if name_pattern is not None and not fnmatch.fnmatchcase(base, name_pattern):
                    continue
                if iname_pattern is not None and not fnmatch.fnmatchcase(base.lower(), iname_pattern):
                    continue

                results.append(candidate)

        return "\n".join(results)

    def _cmd_uname(self, args: List[str]) -> str:
        if not args:
            return "Linux"
        flags = set()
        for arg in args:
            if not arg.startswith("-") or arg == "-":
                return f"uname: extra operand '{arg}'"
            for ch in arg[1:]:
                if ch not in "asnrvmpo":
                    return f"uname: invalid option -- '{ch}'"
                flags.add(ch)

        if "a" in flags:
            return f"Linux {self.hostname} 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux"

        fields = []
        if "s" in flags:
            fields.append("Linux")
        if "n" in flags:
            fields.append(self.hostname)
        if "r" in flags:
            fields.append("5.15.0-91-generic")
        if "v" in flags:
            fields.append("#101-Ubuntu SMP")
        if "m" in flags or "p" in flags:
            fields.append("x86_64")
        if "o" in flags:
            fields.append("GNU/Linux")
        return " ".join(fields) if fields else "Linux"

    def _cmd_id(self, args: List[str]) -> str:
        mode = "full"
        target_user = self.user
        for arg in args:
            if arg in ("-u", "-g", "-un", "-gn"):
                mode = arg
            elif not arg.startswith("-"):
                target_user = arg

        if target_user == "root":
            uid, gid, groups = 0, 0, "0(root)"
        elif target_user == "deploy":
            uid, gid, groups = 1000, 1000, "1000(deploy),27(sudo)"
        else:
            return f"id: '{target_user}': no such user"

        if mode == "-u":
            return str(uid)
        if mode == "-g":
            return str(gid)
        if mode in ("-un", "-gn"):
            return target_user
        return f"uid={uid}({target_user}) gid={gid}({target_user}) groups={groups}"

    def _cmd_ps(self, args: List[str]) -> str:
        full = any(flag in arg for arg in args for flag in ("a", "u", "x", "e", "f"))
        if full:
            return (
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.2 167920 11420 ?        Ss   07:44   0:02 /sbin/init\n"
                "root         412  0.0  0.1  15432  6120 ?        Ss   07:45   0:01 sshd: /usr/sbin/sshd -D [listener]\n"
                "deploy       745  0.1  0.4 218400 24180 ?        Sl   07:45   0:09 /usr/bin/python3 /opt/app/worker.py\n"
                f"{self.user:<8}     889  0.0  0.1   8520  5040 pts/0    Ss   08:12   0:00 -bash\n"
                f"{self.user:<8}     914  0.0  0.0  10040  3412 pts/0    R+   08:16   0:00 ps {' '.join(args)}".rstrip()
            )
        return (
            "  PID TTY          TIME CMD\n"
            "    1 ?        00:00:02 systemd\n"
            "  412 ?        00:00:01 sshd\n"
            "  889 pts/0    00:00:00 bash\n"
            "  914 pts/0    00:00:00 ps"
        )

    def _cmd_echo(self, args: List[str]) -> str:
        idx = 0
        while idx < len(args) and args[idx] in ("-n", "-e", "-E"):
            idx += 1
        rendered = [self._expand_vars(part) for part in args[idx:]]
        return " ".join(rendered)

    def execute(self, command: str, session_id: str = "unknown") -> str:
        cmd = command.strip()
        if not cmd:
            return ""
        try:
            parts = shlex.split(cmd)
        except ValueError:
            parts = cmd.split()
        if not parts:
            return ""

        verb = parts[0]
        args = parts[1:]

        if verb == "pwd":
            return self.cwd
        if verb == "whoami":
            return self.user
        if verb == "id":
            return self._cmd_id(args)
        if verb == "uname":
            return self._cmd_uname(args)
        if verb == "ps":
            return self._cmd_ps(args)
        if verb == "cd":
            return self._cmd_cd(args)
        if verb == "ls":
            return self._cmd_ls(args)
        if verb == "find":
            return self._cmd_find(args)
        if verb == "cat":
            return self._cmd_cat(args, cmd=cmd, session_id=session_id)
        if verb == "echo":
            return self._cmd_echo(args)
        if verb == "clear":
            return "\x1b[2J\x1b[H"
        if verb in ("exit", "logout"):
            return "logout"
        if verb in _NETWORK_COMMANDS:
            return f"bash: {verb}: network access restricted in sandboxed decoy environment"
        return f"bash: {verb}: command not found"
