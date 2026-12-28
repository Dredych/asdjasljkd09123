#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Interactive console for the spoof dylib running inside an iPhone app."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from spoof_probe import Dylib, DylibError, print_identifiers, print_status


DEVICE_PORT = 47831
DEFAULT_TOKEN = "fuckos-profile-local-v1"


def load_profiles():
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "IGAutoFlow"
    result = []
    for path in sorted(base.glob("config_*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        udid = str(data.get("udid") or "").strip()
        if not udid:
            continue
        result.append({
            "path": path,
            "name": str(data.get("name") or data.get("label") or path.stem),
            "udid": udid,
            "tunnel": int(data.get("tunnel_info_port") or 28100),
            "token": str(data.get("profile_command_secret") or DEFAULT_TOKEN),
        })
    return result


def select_profile():
    profiles = load_profiles()
    if profiles:
        print("\nТелефоны из настроек FuckOS:")
        for index, profile in enumerate(profiles, 1):
            print("  {}) {}  [{}]  tunnel={}".format(
                index, profile["name"], profile["udid"], profile["tunnel"]))
        while True:
            value = input("Выбери телефон [1]: ").strip() or "1"
            try:
                return profiles[int(value) - 1]
            except (ValueError, IndexError):
                print("Нет такого номера.")

    print("\nПрофили FuckOS не найдены — введи данные телефона вручную.")
    udid = input("UDID iPhone: ").strip()
    if not udid:
        raise SystemExit("UDID не указан.")
    tunnel = input("Tunnel info port [28100]: ").strip() or "28100"
    token = input("Токен dylib [fuckos-profile-local-v1]: ").strip() or DEFAULT_TOKEN
    return {"name": "manual", "udid": udid, "tunnel": int(tunnel), "token": token}


def free_local_port():
    for port in range(47931, 47962):
        with socket.socket() as candidate:
            try:
                candidate.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise SystemExit("Не найден свободный локальный порт 47931-47961.")


def listening_tunnel_ports():
    """Return plausible go-ios HTTP ports without requiring administrator rights."""
    try:
        result = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"], capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=5)
    except (OSError, subprocess.SubprocessError):
        return []
    ports = set()
    for line in result.stdout.splitlines():
        columns = line.split()
        if len(columns) < 4 or columns[0].upper() != "TCP" or columns[3].upper() != "LISTENING":
            continue
        try:
            port = int(columns[1].rsplit(":", 1)[1])
        except (ValueError, IndexError):
            continue
        if 28000 <= port <= 30000:
            ports.add(port)
    return sorted(ports)


def tunnel_responds(port, udid, timeout):
    url = "http://127.0.0.1:{}/tunnel/{}".format(
        int(port), urllib.parse.quote(str(udid), safe=""))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as response:
            body = response.read(262144)
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, TimeoutError):
        return False
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return False
    return isinstance(value, (dict, list))


def resolve_tunnel(profile):
    preferred = int(profile["tunnel"])
    print("Проверяю tunnel API на порту {}...".format(preferred))
    if tunnel_responds(preferred, profile["udid"], 2.0):
        return preferred
    for candidate in listening_tunnel_ports():
        if candidate == preferred:
            continue
        if tunnel_responds(candidate, profile["udid"], 0.7):
            print("Нашёл фактический tunnel API на порту {}.".format(candidate))
            profile["tunnel"] = candidate
            return candidate
    raise SystemExit(
        "Tunnel API для выбранного iPhone не отвечает. Это не ошибка dylib: "
        "USB-команда ещё не дошла до приложения.\n\n"
        "В FuckOS нажми Hard Reset окружения телефона и дождись зелёной "
        "строки «Tunnel готов», затем снова запусти этот BAT.")


def start_forward(profile, local_port):
    resolve_tunnel(profile)
    command = [
        "ios", "forward", str(local_port), str(DEVICE_PORT),
        "--udid={}".format(profile["udid"]),
        "--tunnel-info-port={}".format(profile["tunnel"]),
    ]
    print("\nЗапускаю USB-forward: localhost:{} -> iPhone:{}".format(
        local_port, DEVICE_PORT))
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise SystemExit("Не найден ios.exe (go-ios). Установи окружение FuckOS.")

    client = Dylib(port=local_port, token=profile["token"], timeout=0.8)
    deadline = time.monotonic() + 12
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output = process.stdout.read() if process.stdout else ""
            raise SystemExit("ios forward завершился с кодом {}:\n{}".format(
                process.returncode, output.strip()))
        try:
            client.command("ping")
            print("Связь с dylib установлена.\n")
            return process, client
        except DylibError as error:
            last_error = error
            time.sleep(0.35)
    process.terminate()
    raise SystemExit(
        "Tunnel отвечает, но dylib не ответила: {}\n\n"
        "Теперь проверь, что именно IPA с новой dylib ОТКРЫТА на выбранном "
        "iPhone. Если приложение открыто — значит сервер внутри dylib не "
        "поднялся или порт 47831 уже занят другим запущенным клоном.".format(last_error))


def dump(data):
    print(json.dumps(data, ensure_ascii=False, indent=2))


def status(client):
    data = client.command("status")
    print_status(data)
    print_identifiers(data.get("identifiers") or {})


def activate_pending(client):
    pending = client.command("pending")
    profile_id = str(pending.get("pending_profile_id") or "").strip()
    if not profile_id:
        print("Pending-профиля нет. Сначала выполни generate.")
        return
    dump(client.command("activate", profile_id=profile_id))


def request_test(client):
    before = client.command("status")
    print("Выполняю rotate...")
    rotated = client.command("rotate")
    print("Новый profile_id:", rotated.get("profile_id"))
    print("Счётчик до действий:", rotated.get("applied_requests"))
    print("\nТеперь на телефоне открой регистрацию/вход и сделай действие, "
          "которое отправляет запрос Instagram.")
    input("После этого нажми Enter здесь...")
    after = client.command("status")
    print_status(after)
    baseline = int(rotated.get("applied_requests") or before.get("applied_requests") or 0)
    current = int(after.get("applied_requests") or 0)
    expected = str(rotated.get("profile_id") or "")
    if current > baseline and str(after.get("last_profile_id") or "") == expected:
        print("\n✅ Профиль реально применился к запросу Instagram: {} -> {}.".format(
            baseline, current))
    else:
        print("\n⚠️ Применение пока не подтверждено: {} -> {}, last_profile_id={}.".format(
            baseline, current, after.get("last_profile_id")))


def console(client):
    actions = {
        "1": ("ping", lambda: dump(client.command("ping"))),
        "2": ("status + hooks + identifiers", lambda: status(client)),
        "3": ("rotate", lambda: dump(client.command("rotate"))),
        "4": ("generate pending", lambda: dump(client.command("generate"))),
        "5": ("activate pending", lambda: activate_pending(client)),
        "6": ("deactivate", lambda: dump(client.command("deactivate"))),
        "7": ("active", lambda: dump(client.command("active"))),
        "8": ("pending", lambda: dump(client.command("pending"))),
        "9": ("переустановить hooks", lambda: dump(client.command("hooks"))),
        "10": ("полный тест применения к запросу", lambda: request_test(client)),
    }
    while True:
        print("\nКоманды dylib:")
        for key, (title, _) in actions.items():
            print("  {:>2}) {}".format(key, title))
        print("   0) выход")
        choice = input("spoof> ").strip()
        if choice in ("0", "q", "quit", "exit"):
            return
        action = actions.get(choice)
        if not action:
            print("Нет такой команды.")
            continue
        try:
            action[1]()
        except DylibError as error:
            print("ОШИБКА:", error)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    print("FuckOS spoof.dylib — консоль живого iPhone")
    print("Открой на телефоне IPA, в которую встроена новая spoof.dylib.")
    profile = select_profile()
    local_port = free_local_port()
    process = None
    try:
        process, client = start_forward(profile, local_port)
        console(client)
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    main()
