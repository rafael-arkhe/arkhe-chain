# Guia de Instalação e Execução para Dispositivos Móveis (Android & iOS)

O Arkhe OS foi projetado desde a sua concepção para ser leve, seguro e capaz de ser executado diretamente em hardware móvel de borda (Android e iOS) através do crate C-ABI `arkhe-mobile`.

---

## 1. Suporte e Metas de Arquitetura

| Sistema Operacional | Arquiteturas Suportadas | Formato da Biblioteca |
|---|---|---|
| **Android** | `aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android` | Biblioteca Dinâmica (`.so`) / Estática (`.a`) |
| **iOS** | `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios` | Framework Estático (`.a` / XCFramework) |
| **Android (Termux)** | `aarch64-unknown-linux-musl`, `aarch64-linux-android` | Binário CLI NATIVO e C-ABI |

---

## 2. Compilação das Bibliotecas Móveis

Antes de integrar o Arkhe OS em uma aplicação Android ou iOS, execute o script de compilação cross-platform:

```bash
# Adicionar alvos móveis ao Rust (se necessário)
rustup target add aarch64-linux-android armv7-linux-androideabi aarch64-apple-ios aarch64-apple-ios-sim

# Compilar para dispositivos móveis
bash scripts/build-mobile.sh
```

Os artefatos gerados estarão em `target/mobile_out/`:
- `include/arkhe_mobile.h` — Cabeçalho C com definições de funções FFI
- `android/` — Bibliotecas `.so` por ABI
- `ios/` — Bibliotecas estáticas `.a` para iPhone e Simulador

---

## 3. Integração no Android

### Opção A: Execução no Termux (Ambiente CLI Móvel)

No app Termux instalado no seu dispositivo Android:

```bash
# 1. Instalar dependências básicas no Termux
pkg update && pkg install -y git rust clang make

# 2. Clonar o repositório
git clone https://github.com/arkhe-os/arkhe.git
cd arkhe

# 3. Executar o instalador para ambiente móvel
bash scripts/install-mobile.sh

# 4. Executar os binários nativos no celular
~/.local/bin/arkhe-os
```

---

### Opção B: Integração NDK / JNI (Aplicativo Android Nativo em Kotlin / Java)

1. Copie o arquivo `libarkhe_mobile.so` correspondente à arquitetura (`arm64-v8a`) para o diretório de jniLibs do seu projeto Android Studio:
   `app/src/main/jniLibs/arm64-v8a/libarkhe_mobile.so`

2. Em Kotlin, defina o wrapper JNI para invocar as funções C-ABI:

```kotlin
class ArkheMobile {
    companion object {
        init {
            System.loadLibrary("arkhe_mobile")
        }
    }

    external fun arkhe_mobile_init(configJson: String): String
    external fun arkhe_mobile_execute_mcp(promptJson: String): String
    external fun arkhe_mobile_status(): String
    external fun arkhe_mobile_free_string(ptr: Long)
}
```

---

## 4. Integração no iOS (Xcode / Swift)

1. Arraste a biblioteca estática `libarkhe_mobile.a` e o arquivo `arkhe_mobile.h` para o seu projeto Xcode.
2. No arquivo Bridging Header do Swift (`YourProject-Bridging-Header.h`), inclua:
   ```c
   #include "arkhe_mobile.h"
   ```

3. Em Swift, utilize as funções diretamente:

```swift
import Foundation

func initArkheMobile() {
    let config = "{\"trust_anchor\":\"arkhe:mobile-node-2026\",\"max_memory_mb\":16,\"enable_pqc\":true}"
    if let configCStr = config.cString(using: .utf8) {
        if let resPtr = arkhe_mobile_init(configCStr) {
            let response = String(cString: resPtr)
            print("Arkhe iOS Init: \(response)")
            arkhe_mobile_free_string(resPtr)
        }
    }
}
```

---

## 5. Perfil de Recursos no Dispositivo Móvel

- **Consumo de RAM**: Limite configurado em até **15 MB de RSS**, evitando que o sistema operacional móvel encerre o aplicativo por uso excessivo de memória em segundo plano.
- **Bateria & CPU**: Inicialização sob demanda e execução sem threads zumbis ociosas.
- **Isolamento de Segurança**: Execução contida dentro da sandbox nativa do aplicativo.
