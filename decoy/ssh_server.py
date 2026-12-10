"""Paramiko SSH listener with scheduled port rotation and dynamic banner mutation."""

import argparse
import random
import secrets
import socket
import threading
import time
from typing import List

BANNERS: List[str] = [
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
    "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.9",
]


def mutate_banner() -> str:
    return random.choice(BANNERS)


def generate_host_key(path: str = "decoy/server_rsa.key") -> "paramiko.RSAKey":
    import paramiko
    from pathlib import Path

    key_path = Path(path)
    if key_path.exists():
        return paramiko.RSAKey.from_private_key_file(str(key_path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(key_path))
    return key


def run_server(host: str = "0.0.0.0", port: int = 2222, min_rotation_sec: int = 30, max_rotation_sec: int = 60) -> None:
    import paramiko
    from database.db import init_db, record_session

    init_db()
    host_key = generate_host_key()
    current_port = port
    banner = mutate_banner()
    session_id = f"sess-{secrets.token_hex(6)}"
    record_session(session_id=session_id, listening_port=current_port, banner=banner, status="active")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(1.0)
    sock.bind((host, current_port))
    sock.listen(16)
    print(f"[HoneyNet-AI] Listening on {host}:{current_port} | Banner: {banner} | Session: {session_id}")

    last_rotation = time.monotonic()
    rotation_interval = random.uniform(min_rotation_sec, max_rotation_sec)

    try:
        while True:
            now = time.monotonic()
            if now - last_rotation >= rotation_interval:
                next_port = random.randint(2200, 2999)
                if next_port != current_port:
                    try:
                        new_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        new_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        new_sock.settimeout(1.0)
                        new_sock.bind((host, next_port))
                        new_sock.listen(16)
                        sock.close()
                        sock = new_sock
                        current_port = next_port
                        banner = mutate_banner()
                        print(f"[Rotation] Switched port to {current_port} | New banner: {banner}")
                    except OSError as exc:
                        print(f"[Rotation] Port {next_port} unavailable ({exc}); keeping {current_port}")
                last_rotation = time.monotonic()
                rotation_interval = random.uniform(min_rotation_sec, max_rotation_sec)

            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue

            threading.Thread(
                target=_handle_client,
                args=(client, addr, host_key, banner, session_id),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\n[HoneyNet-AI] Shutting down SSH decoy.")
    finally:
        sock.close()


def _handle_client(client: socket.socket, addr: tuple, host_key, banner: str, session_id: str) -> None:
    import paramiko
    from database.db import record_auth_attempt, record_command
    from decoy.shell import VirtualLinuxShell

    class DecoyServerInterface(paramiko.ServerInterface):
        def __init__(self) -> None:
            self.username = "root"
            self.exec_command = None
            self.request_event = threading.Event()

        def check_auth_password(self, username: str, password: str) -> int:
            self.username = username
            record_auth_attempt(session_id=session_id, username=username, password=password, source_ip=addr[0], auth_method="password", success=True)
            return paramiko.AUTH_SUCCESSFUL

        def check_channel_request(self, kind: str, chanid: int) -> int:
            return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes) -> bool:
            return True

        def check_channel_shell_request(self, channel) -> bool:
            self.request_event.set()
            return True

        def check_channel_exec_request(self, channel, command: bytes) -> bool:
            self.exec_command = command.decode("utf-8", errors="ignore").strip()
            self.request_event.set()
            return True

    transport = paramiko.Transport(client)
    transport.local_version = banner
    transport.add_server_key(host_key)
    server = DecoyServerInterface()
    chan = None

    try:
        transport.start_server(server=server)
        chan = transport.accept(20)
        if chan is None:
            return
        server.request_event.wait(timeout=5.0)
        shell_user = server.username if server.username in ("root", "deploy") else "root"
        shell_env = VirtualLinuxShell(user=shell_user)

        if server.exec_command is not None:
            if server.exec_command:
                output = shell_env.execute(server.exec_command, session_id=session_id)
                record_command(session_id=session_id, command_text=server.exec_command, output_text=output)
                if output:
                    formatted_output = output.replace("\r\n", "\n").replace("\n", "\r\n")
                    chan.send((formatted_output + "\r\n").encode("utf-8"))
            chan.send_exit_status(0)
            return

        chan.send(f"\r\nWelcome to Ubuntu 22.04.4 LTS ({banner})\r\n\r\n".encode("utf-8"))
        while True:
            chan.send(shell_env.prompt().encode("utf-8"))
            line_chars: List[str] = []
            buf = ""
            eof = False
            while True:
                data = chan.recv(1024)
                if not data:
                    return
                text = data.decode("utf-8", errors="ignore")
                for ch in text:
                    if ch == "\x03":
                        chan.send(b"^C\r\n")
                        line_chars.clear()
                        buf = ""
                        break
                    if ch == "\x04" and not line_chars:
                        chan.send(b"logout\r\n")
                        eof = True
                        break
                    if ch in ("\r", "\n"):
                        chan.send(b"\r\n")
                        buf = "".join(line_chars).strip()
                        break
                    if ch in ("\x7f", "\b"):
                        if line_chars:
                            line_chars.pop()
                            chan.send(b"\b \b")
                    else:
                        line_chars.append(ch)
                        chan.send(ch.encode("utf-8"))
                else:
                    continue
                break

            if eof:
                break
            if buf in ("exit", "logout"):
                chan.send(b"logout\r\n")
                break
            if buf:
                output = shell_env.execute(buf, session_id=session_id)
                record_command(session_id=session_id, command_text=buf, output_text=output)
                if output:
                    formatted_output = output.replace("\r\n", "\n").replace("\n", "\r\n")
                    chan.send((formatted_output + "\r\n").encode("utf-8"))
    except Exception as exc:
        print(f"[Session {session_id}] Client error from {addr}: {exc}")
    finally:
        if chan is not None:
            try:
                chan.close()
            except Exception:
                pass
        try:
            transport.close()
        except Exception:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="HoneyNet-AI SSH Deception Listener")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--min-rotation-sec", type=int, default=30)
    parser.add_argument("--max-rotation-sec", type=int, default=60)
    args = parser.parse_args()
    run_server(args.host, args.port, args.min_rotation_sec, args.max_rotation_sec)


if __name__ == "__main__":
    main()
