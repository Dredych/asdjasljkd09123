# spoof.dylib (unified) — спуфер устройства под AutoFlow 2.0

Одна библиотека вместо трёх:

1. **Совместимость с AutoFlow**: `autoflow/device/profile_bridge.py` общается по
   TCP `47831` с токеном (`fuckos-profile-local-v1` по умолчанию, соответствует
   `FUCKOS_PROFILE_COMMAND_SECRET`), и после повторной регистрации проверяет
   `status` → `applied_requests`, `last_path`, `last_profile_id`.
2. **Спуф устройства**: `UIDevice.identifierForVendor`, `ig_device_id`,
   `X-IG-Device-ID`, `X-IG-Family-Device-ID`, `X-Pigeon-Session-Id`, `X-MID`,
   `device_id`/`family_device_id`/`phone_id`/`pigeon_session_id`/`waterfall_id`/
   `qe_device_id`/`reg_flow_id`/`app_scoped_id` в параметрах запросов, куки
   `x-mid`/`x-ig-device-id`/`x-ig-family-device-id`, `FBFamilyDeviceID` и
   `NSUserDefaults ig_device_id`.
3. **Джейлбрейк-флаг**: C-функции `IGJailbreakCheckIsDeviceJailbroken`,
   `IGJailbreakCheckShouldUseLimitedCheck`, `METADeviceAppearsJailbroken`,
   `IGDeviceReportWithJailbreakInfo` патчатся на `mov w0,#0; ret` (arm64).
4. **DeviceCheck/AppAttest**: `DCDevice.isSupported` → NO,
   `DCAppAttestService.isSupported` → NO, `generateKey`/`attestKey` → nil.
5. **IDFA**: `ASIdentifierManager.advertisingIdentifier` → UUID профиля
   (`advertising_id`), `isAdvertisingTrackingEnabled`/`isAdTrackingEnabled` → YES;
   `ad_id`/`adid`/`advertising_id`/`idfa` в параметрах и заголовках
   переписываются на `advertising_id`.
6. **USDID**: `USDIDRegistrationRecordStore`, `USDIDStorage`, `USDIDStorageBridge`,
   `USDIDSigningIdentity`, `USDIDWebViewCookieInjector`, `IGUSDIDConfigurations`,
   `USDIDPlatformServicesShared` — геттеры `usdid`/`getUSDID`/`currentUSDID`/
   `usdidToken` и т.п. (instance и class методы) возвращают `usdid_uuid` /
   `usdid_token` профиля; ключи `usdid`, `usdid_uuid`, `usdid_token`, `usid`
   в параметрах переписываются.
7. **UIDevice.name** → `iPhone` (и `setName:`), чтобы имя устройства не
   связывало все профили на одном телефоне.

## Протокол AutoFlow

`profile_bridge.py` шлёт одну JSON-строку с `\n`, ждёт JSON-строку с `\n`:

```
{"command":"rotate","token":"fuckos-profile-local-v1"}
```
→
```
{"ok":true,"active":true,"profile_id":"...","generated_at":...,
 "identifiers":{...},
 "hooks":{"builder":true,"url_headers":true,"url_set_header":true,
  "bloks":true,"jailbreak":true,"attest":true,"task_send":true,
  "device_idfv":true,"cookies":true,"family_id":true,
  "idfa":true,"usdid":true,
  "patched_syms":["_IGJailbreakCheckIsDeviceJailbroken", "..."]},
 "applied_requests":0,"last_path":null,"last_profile_id":"...",
 "identifier_vendor":"...","identifier_family":"...",
 "identifier_adid":"...","identifier_usdid":"..."}
```

`verify_retry_profile_applied()` сравнивает `profile_id`/`applied_requests`/
`last_profile_id` — всё отдаётся в `status`. В `status` дополнительно лежат
`identifier_vendor` и `identifier_family` (текущие значения `device_id` и
`family_device_id` из профиля) и `patched_syms` — какие джейлбрейк-функции
реально пропатчились в этом процессе.

## Ручное меню (spoof_ui.dylib)

Отдельная dylib `spoof_ui.dylib` (исходник `spoof_ui/spoof_ui.m`, собирается тем
же `make all` / `build.sh`) — плавающая кнопка **SPOOF** поверх Instagram:

- тап по кнопке — окно «Spoof · устройство»;
- **проверка статуса** — `status` по 47831: `profile_id`, `applied_requests`,
  `last_path`, список включённых `hooks`; вердикт «применён / активен, запросов
  пока нет / не активен»;
- **Спуф (rotate)** — `rotate`, показывает новый `profile_id`;
- **Проверить статус** — перезапрос; **Закрыть** — убрать окно.

Кнопка появляется через 1.5 с после старта приложения, её можно тащить (позиция
запоминается в `NSUserDefaults`, ключ `fuckos.spoofui.button.frame`).
Меню не требует Substrate, общается со `spoof.dylib` по тому же TCP 47831
(токен `fuckos-profile-local-v1`). Вшивается в IPA вместе со `spoof.dylib`
(две dylib в один бандл — через `IPA_Dylib_Injector`).

## Сборка

GitHub Actions (`.github/workflows/build.yml`), Theos на macOS:

```
THEOS=~/theos make FINALPACKAGE=1 PROFILE_COMMAND_SECRET=...
```

или `./build.sh`. Артефакт: `artifact/spoof.dylib`.

### Как загрузить и собрать

1. Распакуй архив `spoof-dylib-unified-github.zip` — внутри папка
   `spoof-dylib-unified/` со всем репозиторием.
2. Заливай **содержимое** этой папки в корень нового GitHub-репозитория
   (`.github/workflows/build.yml`, `spoof.m`, `Makefile`, `build.sh`,
   `control`, `README_RU.md`, `.gitignore`, `tools/spoof_test_tool/`).
3. GitHub → репозиторий → вкладка **Actions** → workflow **Build spoof.dylib**
   → **Run workflow** (branch `main`).
4. После завершения скачай artifact **spoof-dylib** → внутри `spoof.dylib`.
5. Опционально: в Settings → Secrets и Variables → Actions добавь
   `PROFILE_COMMAND_SECRET` (если менял токен AutoFlow).
6. Дальше — вшить в IPA через `IPA_Dylib_Injector`:
   `spoof.dylib` + `pidoras.dylib` + `ReverserPoshelNaxuy)_v2.0.0.dylib`.

Проверка на телефоне: `tools/spoof_test_tool/run_probe.bat` (см. её README).

## Что вшивать в IPA

`spoof.dylib` (этот) + `pidoras.dylib` (TestFlightNagPatch) при желании +
`ReverserPoshelNaxuy)_v2.0.0.dylib` (NoPluginsPatch) при желании.
`zsign -a -2 -z 9 -l spoof.dylib ...`.
