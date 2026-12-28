# spoof_probe — проверка спуфера dylib на живом iPhone

Запускать при **открытом Instagram** с вшитой `spoof.dylib` (и с поднятым
USB-forward, который AutoFlow и так делает).

## Быстрый запуск

1. Открой Instagram на телефоне (с вшитым `spoof.dylib`).
2. Запусти `run_probe.bat` (или `python spoof_probe.py`).
3. Скрипт найдёт порт dylib (47831…47841), сделает `ping`, `status`, `rotate`,
   подождёт 8 секунд, снова `status` — и напечатает:

```
  active:            True
  profile_id:        ...
  applied_requests:  15        ← выросло после rotate → профиль уехал в запрос
  last_path:         bloks/caa.reg.create_account
  last_profile_id:   ...

  ХУКИ — что из спуфа реально установилось
  [OK   ] builder        IGAPIRequestBuilder — params + device_id
  [OK   ] url_headers    IGURLRequest allHTTPHeaderFields — X-IG-Device-ID / family / X-Pigeon / X-MID
  [OK   ] bloks          IGBloksAsyncActionHandler — caa.reg.* params
  [OK   ] jailbreak      IGJailbreakCheck* / METADeviceAppearsJailbroken — patched
  [OK   ] attest         DCDevice / DCAppAttestService — disabled
  [OK   ] idfa           ASIdentifierManager advertisingIdentifier
  [OK   ] usdid          USDID getters — usdid / usdid token
  [нет  ] ...
  Пропатченные джейлбрейк-функции:
    - _IGJailbreakCheckIsDeviceJailbroken
    - ...
```

и «ВЕРДИКТ» в конце.

## Что значат поля

| поле | смысл |
|---|---|
| `hooks.<name>` | true → этот хук в этом процессе нашёл класс/селектор и встал |
| `hooks.patched_syms` | какие C-функции джейлбрейк-детекторов реально пропатчены |
| `applied_requests` | сколько раз профиль уже **реально** подставился в запрос |
| `last_path` | путь последнего запроса, куда подставился профиль |
| `last_profile_id` | какой profile_id последним применился |
| `identifier_vendor/family/adid/usdid` | текущие значения из NSUserDefaults (что профиль положил) |

## Режимы

```
python spoof_probe.py --action probe      # default: ping→status→rotate→ждём→status
python spoof_probe.py --action status     # только статус, без rotate
python spoof_probe.py --action interactive  # команды вручную: rotate/status/generate/...
python spoof_probe.py --action ping       # проверка связи
python spoof_probe.py --try-all           # найти порт dylib среди 47831..47841
```

Если AutoFlow не держит USB-forward открытым — подними его сам:

```
python spoof_probe.py --udid <UDID> --device-port 47831 --tunnel-info-port <PORT>
```

(эквивалент `ios forward 47831 47831 --udid=<UDID> --tunnel-info-port=<PORT>`).

## Токен

По умолчанию `fuckos-profile-local-v1` (совпадает с
`profile_command_secret` в `config_*.json` AutoFlow и
`FUCKOS_PROFILE_COMMAND_SECRET` при сборке dylib). Если менял токен —
`--token <секрет>`.

## Что смотреть, чтобы понять «чётко ли спуфится»

- все `hooks.*` — `OK`, особенно `builder`, `url_headers`, `bloks`,
  `jailbreak`, `idfa`, `usdid`;
- `patched_syms` — 4 символа, если нет — dlopen их не нашёл;
- после `rotate` → `applied_requests` вырос и `last_path` не пустой;
- `identifier_vendor != identifier_family != identifier_adid != identifier_usdid`.

Если что-то `нет` — скопируй вывод целиком и пришли; по нему видно, какую
часть 459.1 надо докрутить в `spoof.m`.
