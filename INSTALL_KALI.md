# DRN-AURA 0.34.1 Native — Kali kurulum notu

## Hazır Linux x86-64 ikilisi

```bash
sudo apt update
sudo apt install -y libjson-c5 libssl3 liblzma5 zlib1g libzstd1 libbrotli1
chmod +x ./bin/aura
./bin/aura --version
./bin/aura --help
```

Python veya pip gerekmez. `liblzma5`, `zlib1g` ve `libbrotli1`, build sırasında ilgili geliştirme paketleri bulunduysa EDK2 LZMA, gzip/zlib ve Brotli GUID-defined UEFI section decoder'larının runtime bağımlılıklarıdır. Z3 sistemde mevcutsa CFG path analizinde isteğe bağlı SMT çözümü kullanılır; değilse uygulama çalışmaya devam eder ve SMT durumunu `unavailable` olarak raporlar. PI `EFI_SECTION_COMPRESSION` type 1 / EFI PBIT=4, ayrı Tiano PBIT=5, CRC32, LZMA ve opsiyonel gzip/zlib/Brotli yolları sınırlı bellek bütçesiyle desteklenir.

```bash
sudo apt install -y libz3-4
```

## Kaynaktan derleme

```bash
sudo apt install -y build-essential cmake pkg-config libjson-c-dev libssl-dev liblzma-dev zlib1g-dev libbrotli-dev
./build.sh
```

## Tek ELF / PE

```bash
./bin/aura analyze-elf "/path/to/elf" \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --java-home /usr/lib/jvm/java-25-openjdk-amd64 \
  --out "$HOME/aura-results/elf"

./bin/aura analyze-binary "/path/to/binary.exe" \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --out "$HOME/aura-results/binary"
```

## Çıkarılmış firmware ağacı

```bash
./bin/aura analyze-tree "/path/to/extracted-firmware" \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --java-home /usr/lib/jvm/java-25-openjdk-amd64 \
  --out "$HOME/aura-results/firmware"
```

## UEFI image / firmware capsule

```bash
./bin/aura analyze-uefi "/path/to/firmware.fd" \
  --ghidra-headless /usr/share/ghidra/support/analyzeHeadless \
  --out "$HOME/aura-results/uefi"
```

## AddressSanitizer / UndefinedBehaviorSanitizer test derlemesi

```bash
sudo apt install -y clang
CC=clang CXX=clang++ cmake -S . -B build-asan \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON -DAURA_ENABLE_SANITIZERS=ON
cmake --build build-asan --parallel 2
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir build-asan --output-on-failure
```

## Ghidra notu

Ghidra `analyzeHeadless` ve onunla uyumlu tam JDK gereklidir. Büyük analizlerde varsayılan Ghidra wall-clock timeout kapalıdır; isteğe bağlı `--timeout 1..604800` verilebilir. Durdurmak için Ctrl-C kullanılır; native analiz güvenli kontrol noktasında durur, aktif Ghidra child process group’u kapatılır. EFI PBIT=4 / PI_STD, ayrı Tiano PBIT=5 ve build'de mevcut codec'lere bağlı GUID-defined section decoder'ları desteklenir. TE modülleri PE’ye normalize edilerek Ghidra’ya gönderilir. Ghidra'nın program/decompiler API'si nedeniyle pakette `AURAExport.java` bulunur. Ana analiz motoru C++20'dir; Java yalnızca Ghidra içinden P-code/CFG verisini dışa aktarır. Gerçek firmware üzerinde import, loader ve decompiler uyumluluğu kullanılan Ghidra sürümünde ayrıca doğrulanmalıdır.
