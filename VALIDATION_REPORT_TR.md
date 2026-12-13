# DRN-AURA 0.34.0 Native — Doğrulama raporu

Tarih: 2026-12-05

## Sürüm özeti

0.34.0, 0.33.0 tabanındaki sınırlı interprocedural path-state, script project-index ve concurrency aday analizini korur. Bu sürümde başlıca yeni güvenlik sertleştirmesi, UEFI native guided-decoder eklentilerinin ana AURA sürecinden ayrılmasıdır. Python dynamic-import alias kapsamı ve unresolved dynamic-import raporlaması da genişletilmiştir.

## UEFI plugin process isolation

Linux üzerinde decoder callback'leri iki ayrı çağrı için iki ayrı child process'te çalışır: output-size query ve decode.

- Varsayılan wall-clock deadline callback başına 35 saniyedir. `AURA_UEFI_PLUGIN_TIMEOUT_MS` 100–120000 ms aralığında override edebilir.
- CPU resource limit 30 saniye; core dump ve dosya büyümesi kapalıdır.
- Address-space limiti child'ın devraldığı mevcut sanal adres alanına göre ek 2 GiB olarak hesaplanır. Bu, ASan shadow mapping gibi önceden ayrılmış geniş VMA'ları bozmadan ek bellek tüketimini sınırlar.
- Child'ın AURA'dan devraldığı descriptor'lar kapatılır; standart giriş/çıkış da kapalıdır.
- Linux seccomp seçilmiş file open/mutation, socket/network, exec, process creation, ptrace, mount, BPF/perf ve process-memory syscall'larını reddeder.
- Plugin output buffer'ı `PROT_NONE` guard page'in hemen önünde biter; advertised output sınırından sonraki write child'ı fault ettirir.
- Child crash/signal, timeout, status-record hatası veya seccomp kurulum hatası parser warning'e dönüşür. Parent analiz süreci yaşamaya devam eder ve UEFI raporunu `partial` olarak yazabilir.
- Linux dışındaki sistemlerde native plugin callback'leri in-process fallback ile çalıştırılmaz; desteklenmeyen izolasyon platformu açıkça reddedilir.

Adversarial test fixture'ları doğruladı:

1. Normal kopyalama decoder'ı başarılı biçimde çalışıyor.
2. Output buffer'ın bir byte dışına yazan decoder child process'te sinyal alıyor; parent JSON raporu yazıyor.
3. Sonsuz döngü yapan decoder 250 ms test timeout'u ile sonlandırılıyor; parent çalışmaya devam ediyor.
4. Decoder `unlink`, `open`, `socket` ve `execve` deniyor; seccomp `EPERM` ile engelliyor ve sentinel dosyası korunuyor.

Bu process isolation katmanı tam bir hostile-code sandbox değildir. Kernel attack surface'i, izin verilen CPU/memory tüketimini veya decoder'ın döndürdüğü crafted içeriği tamamen ortadan kaldırmaz. Yalnızca güvenilir kaynaktan plugin yükleyin. Bilinmeyen vendor GUID verisini doğru çözmek için vendor codec'i veya reverse engineering gerekir; evrensel decoder iddiası yoktur.

## Script project-index kapsamı

- Python static imports ve relative package imports; Lua `require`; Shell `source`/dot include özetleri bounded fixed-point ile yayılır.
- `importlib as alias`, `from importlib import import_module as alias`, literal `importlib.import_module()` ve `__import__()` module targets tanınır.
- Değişkenle oluşturulan/nonliteral dynamic module name unresolved import olarak sayılır; sessizce çözümlenmiş kabul edilmez.
- Yeni fixture'larla toplam 20 script project-index testinde taranır; module alias import'ları sink summary'lerine bağlanır.

Bu native parser Python, Bash veya Lua'nın tüm sürümlerinin eksiksiz grammar/semantic implementation'ı değildir. Desteklenmeyen gramer ve dinamik/reflection tabanlı import'lar unresolved/opaque kalabilir.

## Interprocedural path ve concurrency sınırları

- Caller/callee context, call/return route, formal-to-root symbolic identity ve path predicate taşınması bounded path-state ile yapılır.
- Context, path, SMT ve P-code bütçeleri aşıldığında analiz tam başarı gibi sunulmaz; belirsizlik/partial işaretlenir.
- Concurrency pass; çözülebilen pthread/C11, Windows ve seçilmiş RTOS thread-entry çağrılarını, global LOAD/STORE erişimlerini, transitive callee closure'ı, modeled lockset ve join bariyerlerini karşılaştırır.
- Race bulguları statik adaydır; runtime overlap kanıtı değildir. Tanınmayan thread callback'leri, custom lock wrapper'ları, atomics, scheduler ve alias pattern'leri unresolved/inconclusive kalabilir.

## Build ve test doğrulaması

### Temiz GCC Release build

- GCC 14.2, C++20, `-Werror`, Release `-O1 -DNDEBUG`.
- Yeni paket kaynak dizininden temiz CMake configure ve derleme başarılı.
- CTest 8/8 üç bağımsız tam çalıştırmada geçti (3 × 8/8).
- Her koşuda 212.097 P-code operasyonlu large-stream testi ve adversarial UEFI plugin runtime testi dahil.
- Script tarama testi 20 script'i, cross-file alias ve unresolved dynamic import fixture'larını doğruladı.

### Clang sanitizer alt-sistem testleri

Clang 17 ile ASan, UBSan ve LeakSanitizer etkin olarak dört hedef derlendi ve geçti:

- `cfg_path_predicates`
- `uefi_fv_ffs_pe32_parser`
- `native_script_buffer_parser`
- `sarif_and_cyclonedx_exports`

Sonuç: 4/4; `detect_leaks=1`, `halt_on_error=1`; sanitizer raporu yok. Tam `aura` CLI sanitizer derlemesi bu çalışma ortamındaki 300 saniyelik derleme sınırını aştı; tam CLI sanitizer çalıştırması doğrulanmış değildir.

### libFuzzer

Clang 17 + libFuzzer + ASan/UBSan, her hedefte 10.000 koşu; her örnek için 2 saniye timeout ve 64 KiB max input:

| Fuzz hedefi | Koşu | Tepe RSS | Sonuç |
|---|---:|---:|---|
| UEFI parser | 10.000 | ~37 MiB | Crash/sanitizer bulgusu yok |
| EFI/Tiano decoder | 10.000 | ~39 MiB | Crash/sanitizer bulgusu yok |
| Script analyzer | 10.000 | ~192 MiB | Crash/sanitizer bulgusu yok |

## Henüz doğrulanmayan dış ortam

Ghidra 12.2_DEV, kullanıcının Kali sistemi ve gerçek cihaz firmware'leri üzerinde bu oturumda uçtan uca çalıştırılmadı. Bu nedenle gerçek firmware'de bulunan her PE/TE, vendor GUID, custom ABI, callback, concurrency pattern veya script runtime davranışının çözüleceği iddia edilmez.
