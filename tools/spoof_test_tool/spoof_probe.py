#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
probe_spoof.py — "what does my spoof dylib actually do?" tester.

Run it while Instagram (with the injected spoof.dylib) is open.
It talks to the dylib's localhost command server (127.0.0.1:47831)
via the same USB forward AutoFlow uses, runs the whole command set and
prints what the library reports about itself:
  - hooks installed (builder/url headers/bloks/attest/idfa/usdid/...)
  - patched jailbreak symbols
  - active profile identifiers
  - applied_requests / last_path / last_profile_id (did a request really
    carry the profile?)
  - and which well-known device fingerprints it hooks (by looking at the
    JSON the dylib still exposes through `status`).

Usage:
    python probe_spoof.py                  # try port 47831
    python probe_spoof.py --port 47831 --token fuckos-profile-local-v1
    python probe_spoof.py --udid <UDID> --go-ios ios   # also start forward
    python probe_spoof.py --try-all        # scan 47831..47841

No third-party dependencies: json/socket only.
"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time

DEFAULT_PORT = 47831
DEFAULT_TOKEN = "fuckos-profile-local-v1"
DEFAULT_SECRET_HINT = "смотри config_*.json → profile_command_secret"


class DylibError(RuntimeError):
    pass


class Dylib:
    def __init__(self, port=DEFAULT_PORT, token=DEFAULT_TOKEN, timeout=4.0):
        self.port = int(port)
        self.token = str(token)
        self.timeout = float(timeout)

    def command(self, name, **extra):
        payload = {"command": str(name), "token": self.token, **extra}
        wire = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            with socket.create_connection(("127.0.0.1", self.port),
                                          timeout=self.timeout) as conn:
                conn.sendall(wire)
                received = b""
                while len(received) < 65536:
                    chunk = conn.recv(2048)
                    if not chunk:
                        break
                    received += chunk
                    if b"\n" in chunk:
                        break
        except OSError as exc:
            raise DylibError(
                "нет связи с dylib на 127.0.0.1:{} ({})".format(self.port, exc)
            ) from None
        line = received.split(b"\n", 1)[0]
        if not line:
            raise DylibError("dylib вернула пустой ответ")
        try:
            data = json.loads(line.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            raise DylibError("dylib вернула невалидный JSON: {!r}".format(line[:120]))
        if not isinstance(data, dict):
            raise DylibError("dylib вернула не объект: {!r}".format(type(data)))
        if not data.get("ok"):
            raise DylibError("команда {} отклонена: {}".format(
                name, data.get("error") or "unknown"))
        return data


# ---------------------------------------------------------------------------
# tiny USB-forward starter (go-ios compatible with AutoFlow's transport.py)
# ---------------------------------------------------------------------------
def start_forward(udid: str, local_port: int, device_port: int,
                  tunnel_info_port: int, go_ios: str = "ios"):
    """Start `ios forward <local> <device> --udid=... --tunnel-info-port=...`."""
    cmd = [
        go_ios, "forward", str(local_port), str(device_port),
        "--udid={}".format(udid),
        "--tunnel-info-port={}".format(tunnel_info_port),
    ]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise SystemExit("не удалось запустить {}: {}".format(go_ios, exc))
    # wait for the local port to accept
    for _ in range(40):
        try:
            with socket.create_connection(("127.0.0.1", local_port), timeout=0.4):
                return proc
        except OSError:
            time.sleep(0.25)
    proc.terminate()
    raise SystemExit("USB-forward не открыл порт {}".format(local_port))


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------
HOOK_NAMES = [
    ("builder", "IGAPIRequestBuilder — params + device_id"),
    ("url_headers", "IGURLRequest allHTTPHeaderFields — X-IG-Device-ID / family / X-Pigeon / X-MID"),
    ("url_set_header", "IGURLRequest setValue:forHTTPHeaderField:"),
    ("bloks", "IGBloksAsyncActionHandler — caa.reg.* params"),
    ("jailbreak", "IGJailbreakCheck* / METADeviceAppearsJailbroken — patched"),
    ("attest", "DCDevice / DCAppAttestService — disabled"),
    ("task_send", "NSURLSessionTask resume — headers before send"),
    ("device_idfv", "UIDevice identifierForVendor"),
    ("cookies", "NSHTTPCookieStorage — x-mid / x-ig-device-id / family cookies"),
    ("family_id", "FBFamilyDeviceID — family_device_id"),
    ("idfa", "ASIdentifierManager advertisingIdentifier"),
    ("usdid", "USDID getters — usdid / usdid token"),
]

IDENT_NAMES = [
    ("device_id", "device_id / ig_device_id"),
    ("family_device_id", "family_device_id"),
    ("advertising_id", "advertising_id (IDFA)"),
    ("usdid_uuid", "usdid_uuid (USDID)"),
    ("usdid_token", "usdid_token"),
    ("phone_id", "phone_id"),
    ("pigeon_session_id", "pigeon_session_id"),
    ("waterfall_id", "waterfall_id"),
    ("reg_flow_id", "reg_flow_id"),
    ("qe_device_id", "qe_device_id"),
    ("app_scoped_id", "app_scoped_id"),
    ("vendor_id", "vendor_id (IDFV base)"),
    ("machine_id", "machine_id (X-MID)"),
    ("analytics_session_id", "analytics_session_id"),
    ("guid", "guid / device_guid"),
]


def line(char="-", n=72):
    return char * n


def section(title):
    print("\n" + line("=", 72))
    print("  " + title)
    print(line("=", 72))


def print_status(data: dict):
    section("СТАТУС DYLIB")
    print("  active:            {}".format(data.get("active")))
    print("  profile_id:        {}".format(data.get("profile_id")))
    print("  generated_at:      {}".format(data.get("generated_at")))
    print("  applied_requests:  {}".format(data.get("applied_requests")))
    print("  last_path:         {}".format(data.get("last_path")))
    print("  last_profile_id:   {}".format(data.get("last_profile_id")))
    print("  pending_profile_id:{}".format(data.get("pending_profile_id")))

    hooks = data.get("hooks") or {}
    section("ХУКИ — что из спуфа реально установилось")
    if not hooks:
        print("  (dylib не вернула hooks — вероятно, старый FuckOSDeviceProfile без диагностики)")
    for key, desc in HOOK_NAMES:
        val = hooks.get(key)
        mark = "OK   " if val else "нет  "
        print("  [{}] {:14s} {}".format(mark, key, desc))

    patched = hooks.get("patched_syms") or []
    print("\n  Пропатченные джейлбрейк-функции:")
    if patched:
        for s in patched:
            print("    - " + str(s))
    else:
        print("    (нет — dlopen/dlsym не нашли символы в этом процессе)")

    print("\n  Доп. поля из NSUserDefaults:")
    print("    identifier_vendor: " + str(data.get("identifier_vendor")))
    print("    identifier_family: " + str(data.get("identifier_family")))
    print("    identifier_adid:   " + str(data.get("identifier_adid")))
    print("    identifier_usdid:  " + str(data.get("identifier_usdid")))


def print_identifiers(ids: dict):
    section("ИДЕНТИФИКАТОРЫ АКТИВНОГО ПРОФИЛЯ")
    if not ids:
        print("  (профиль пуст — сделай rotate)")
        return
    for key, desc in IDENT_NAMES:
        val = ids.get(key)
        if val:
            print("  {:22s} {}  =  {}".format(key, desc, val))


def verdict(hooks: dict, status: dict):
    section("ВЕРДИКТ")
    important = ["device_idfv", "builder", "url_headers", "bloks",
                 "jailbreak", "attest", "idfa", "usdid", "task_send"]
    missing = [k for k in important if not hooks.get(k)]
    if not missing:
        print("  ✅ Все ключевые хуки встали.")
    else:
        print("  ⚠️ Не встали/не нашли: " + ", ".join(missing))
        print("     — смотри hooks и patched_syms выше; пришли вывод Толику.")
    applied = int(status.get("applied_requests") or 0)
    if applied > 0:
        print("  ✅ applied_requests={} — профиль реально уехал в запрос "
              "(last_path={}).".format(applied, status.get("last_path")))
    else:
        print("  ⛔ applied_requests=0 — ни один запрос ещё не получил профиль.")
        print("     Открой регистрацию/вход в инсте и перепроверь status.")
    if status.get("last_profile_id") != status.get("profile_id"):
        print("  ⚠️ last_profile_id != profile_id — проверь, что rotate() "
              "сработал после открытия приложения.")


def run(port, token, action):
    dylib = Dylib(port=port, token=token)
    if action == "ping":
        print(dylib.command("ping"))
        return
    if action == "interactive":
        print("Команды: status | rotate | generate | activate | deactivate | quit")
        while True:
            try:
                cmd = input("spoof> ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if cmd in ("quit", "exit", "q", ""):
                break
            try:
                if cmd == "status":
                    print_status(dylib.command("status"))
                elif cmd in ("rotate", "generate", "activate", "deactivate",
                             "active", "pending", "hooks", "ping"):
                    print(json.dumps(dylib.command(cmd), ensure_ascii=False, indent=2))
                else:
                    print("неизвестно:", cmd)
            except DylibError as exc:
                print("ошибка:", exc)
        return

    # default: full probe
    ping = dylib.command("ping")
    section("ПИНГ")
    print("  {}", ping)

    start_status = dylib.command("status")
    start_applied = int(start_status.get("applied_requests") or 0)
    start_profile = start_status.get("profile_id")

    rot = dylib.command("rotate")
    print_status(rot)
    print_identifiers(rot.get("identifiers") or {})

    if action == "probe":
        # let the app send a few requests, then show the delta
        print("\nЖдём 8 секунд, чтобы Instagram отправил запросы с новым профилем…")
        time.sleep(8)
        after = dylib.command("status")
        hooks = after.get("hooks") or {}
        print_status(after)
        if start_profile == after.get("profile_id"):
            print("\n  profile_id не сменился после rotate — странно")
        print("\n  applied_requests: {} → {} (до/после rotate)".format(
            start_applied, after.get("applied_requests")))
        verdict(hooks, after)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Probe the injected spoof dylib while Instagram is open")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--token", default=None,
                    help="profile_command_secret (default " + DEFAULT_TOKEN + ")")
    ap.add_argument("--udid", default=None, help="start go-ios USB forward for this UDID")
    ap.add_argument("--device-port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--tunnel-info-port", type=int, default=49152)
    ap.add_argument("--go-ios", default="ios")
    ap.add_argument("--action", choices=("probe", "status", "ping", "interactive"),
                    default="probe")
    ap.add_argument("--try-all", action="store_true",
                    help="scan localhost ports %d..%d and pick the dylib one" % (DEFAULT_PORT, DEFAULT_PORT + 10))
    args = ap.parse_args(argv)

    token = args.token or DEFAULT_TOKEN
    port = args.port

    proc = None
    if args.udid:
        proc = start_forward(args.udid, args.port, args.device_port,
                             args.tunnel_info_port, args.go_ios)
    try:
        if args.try_all:
            ok = None
            for p in range(DEFAULT_PORT, DEFAULT_PORT + 11):
                try:
                    Dylib(port=p, token=token, timeout=1.0).command("ping")
                    ok = p
                    break
                except DylibError:
                    continue
            if ok is None:
                raise SystemExit("dylib не отвечает ни на одном порту {}-{}".format(
                    DEFAULT_PORT, DEFAULT_PORT + 10))
            port = ok
            print("нашли dylib на порту {}".format(port))

        if args.action == "status":
            d = Dylib(port=port, token=token)
            st = d.command("status")
            print_status(st)
            print_identifiers(st.get("identifiers") or {})
            verdict(st.get("hooks") or {}, st)
        elif args.action == "ping":
            run(port, token, "ping")
        elif args.action == "interactive":
            run(port, token, "interactive")
        else:
            run(port, token, "probe")
    except DylibError as exc:
        raise SystemExit("ОШИБКА: {}\nПодсказка: {}".format(exc, DEFAULT_SECRET_HINT))
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass


if __name__ == "__main__":
    main()
