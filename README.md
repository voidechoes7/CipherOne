# CipherOne

**Master App unificada de ciberseguridad 100% offline-first** construida con **Tauri 2 + Rust + React 19 + TypeScript + Tailwind CSS v4**, diseñada para ejecutarse como una sola aplicación nativa (incluyendo un único `.ipa` para iOS compatible con **Sideloadly**, además de Android `.apk`, Windows `.exe` y Linux `.deb`/`.AppImage`).

## Módulos integrados

1. **CipherVault (Fortress — Edición Completa, SIN trial)** (`crates/cvz-core`)
   - Bóvedas cifradas Zero-Knowledge (CVZ v1 + interoperabilidad **Cryptomator Format 8 / `SIV_GCM`**)
   - Cifrado de archivos individuales `.cvxenc`
   - Parámetros **Argon2id** configurables, verificación de integridad autenticada y 10 temas claros/oscuros.
2. **CipherPass v0.7.3** (`crates/cipherpass-core`)
   - Gestor de contraseñas **KDBX 4 / 4.1** + **TOTP 2FA** + **Blindaje Post-Cuántico NIST FIPS 203 ML-KEM-1024**
   - Importación/exportación Bitwarden JSON/CSV y KDBX, long-press copy, temporizador persistente de portapapeles, biometría (Face ID / Android BiometricPrompt) y menú dedicado de carpetas/subcarpetas.
   - Todo el hardening preservado: `#![forbid(unsafe_code)]`, `Zeroize`/`ZeroizeOnDrop`, validación de rutas IPC anti-traversal/symlink/keystore y límites de tamaño/KDF.
3. **CipherGenX v1.1.2** (`crates/ciphergen-core`)
   - Suite de generación criptográfica CSPRNG nativa en Rust: contraseñas, Diceware ES (8,192) / EN (EFF 7,776), BIP-39, llaves Hex/Base32/Base64URL, UUID v4, códigos 2FA, bóveda stateless Argon2id, QR offline y analizador de entropía real con historial efímero solo en RAM.

## Arquitectura y aislamiento

- **Workspace Rust unificado**: `crates/cvz-core`, `crates/cipherpass-core`, `crates/ciphergen-core` y `src-tauri`.
- **Comandos IPC con namespaces estrictos**: `vault_*`, `pass_*`, `genx_*` y `cipherone_*` (`cipherone_lock_all`, `cipherone_security_status`).
- **Almacenamiento aislado por módulo**:
  - `app_local_data_dir/ciphervault/`
  - `app_local_data_dir/cipherpass/`
  - `app_local_data_dir/ciphergenx/`
- **CSP y capacidades mínimas**: `connect-src 'none'`, cero telemetría, acceso a sistema de archivos mediado estrictamente por comandos Rust auditados.
- **Master Hub + Quick Switcher Bar**: Cambio instantáneo entre los 3 módulos sin reiniciar la app, con botón global **Lock All / Zeroize** y respeto total de auto-lock y limpieza en segundo plano.

## Verificación local

```bash
npm ci
npm run build
npm test
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
