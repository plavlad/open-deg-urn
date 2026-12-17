# Локальный QR-пропуск с телеметрией устройства и BLE-меткой (`ElectoralQrPass`)

Полностью автономное Android-приложение (без разрешения `INTERNET`), реализующее:

1. **Локальную регистрацию и вход** с именем, фамилией и локальным PIN-кодом (хранится в `EncryptedSharedPreferences` на базе Android Keystore).
2. **Выбор режима после входа:**
   - **Получить QR-код** (режим предъявления)
   - **Сканировать QR-код** (режим проверки / сканера)
3. **Обязательную проверку Bluetooth** как при предъявлении кода, так и при сканировании (блокирует генерацию и сканирование, пока Bluetooth выключен или не выданы BLE-разрешения).
4. **Шифрование максимума данных об устройстве в каждый QR-код (`Deflate + AES-256-GCM`):**
   - `airplaneModeOn` (режим полёта)
   - `deviceTimeEpochMs`, `deviceTimeIso`, `elapsedRealtimeMs`, `uptimeMs`, `timezoneId`, `bootCount`
   - `wifiEnabled`, `wifiConnected`, `wifiSsidHash`, `wifiBssidHash`, `wifiRssi`, `wifiLinkSpeedMbps`, `wifiFreqMhz`
   - `bluetoothEnabled`, `bluetoothNameHash`, `bluetoothScanMode`
   - `internetConnected`, `internetValidated`, `transportTypes`, `isMetered`, `vpnActive`
   - `batteryLevelPct`, `batteryCharging`, `chargeSource`, `batteryTempTenthsC`, `batteryVoltageMv`, `powerSaveMode`
   - `screenWidthPx`, `screenHeightPx`, `densityDpi`, `screenBrightness`, `screenRotation`
   - `nfcEnabled`, `locationEnabled`, `developerOptionsEnabled`, `adbEnabled`, `audioRingerMode`, `locale`
   - `manufacturer`, `brand`, `model`, `hardware`, `board`, `sdkInt`, `securityPatch`, `supportedAbis`
   - `totalRamBytes`, `availRamBytes`, `freeStorageBytes`, `totalStorageBytes`
   - `sensorsCount`, `sensorsDigest`, `lightLux`, `magneticFieldUt`, `deviceInstallHash`
   - Свежий 96-битный `SecureRandom` IV и 128-битный `nonce` на каждую генерацию (каждый QR-код уникален).
5. **BLE-метку и статус «ОТКЛОНЕНО» до подключения к интернету:**
   - После успешного сканирования сканер запускает BLE Advertising маяк (`Manufacturer ID = 0xFFFF`, 21-байтный пакет `EQR1 | 0x01 | sessionToken | markId | timestamp`).
   - Предъявляющее устройство ловит BLE-метку через `BluetoothLeScanner`, мгновенно фиксирует `isRejected = true` и зашивает статус `REJECTED` + данные `bleMark` в каждый последующий QR-код.
   - Блокировка сохраняется в зашифрованном хранилище даже при перезапуске приложения или перерегистрации **до момента появления валидного подключения к интернету** (`ConnectivityManager` + `NET_CAPABILITY_VALIDATED`).

## Сборка и тестирование

```bash
cd android_app
./gradlew testDebugUnitTest assembleDebug
```

Готовый debug APK: `android_app/app/build/outputs/apk/debug/app-debug.apk`.
Для установки на подключённый по USB телефон:

```bash
adb install -r android_app/app/build/outputs/apk/debug/app-debug.apk
```
