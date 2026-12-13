# DRN-AURA Native — mimari

## Bileşenler ve veri akışı

1. **Format router:** ELF, PE/COFF, TE, Shell/Lua/Python script ve UEFI/FMP adaylarını ayırır. Girdi türü doğrulanmadan analiz motoruna gönderilmez.
2. **Ghidra adapter:** ELF ve desteklenen PE/COFF modüllerini Ghidra Headless ile analiz eder. Ghidra'nın Java API'si nedeniyle `AURAExport.java` yalnızca program, CFG, çağrı referansları ve High-P-code verisini NDJSON'a aktarır.
3. **Streaming ingest:** NDJSON her satırda doğrulanır. P-code operasyonları spool dosyasına eklenir; firmware'in tamamı RAM'e alınmaz.
4. **Program index:** Fonksiyon sınırları, temel bloklar, çağrı grafiği, explicit indirect-call adayları ve P-code spool aralıkları indekslenir.
5. **Data-flow engine:** Kaynak/sink sözleşmeleri, varnode tanımları, selected pointer-content propagation ve sınırlı fonksiyonlar arası parametre/dönüş/yazma özetlerini hesaplar.
6. **Path engine:** CFG üzerinde bütçeli yol araması yapar. Sabit branch koşulları, tekrarlanan predicate çelişkileri ve desteklenen High-P-code ifadeleri için isteğe bağlı Z3 bit-vector solver kullanılır.
7. **Script triage:** Shell, Lua ve Python dosyalarını sınırlı satır/bayt okuyucusuyla inceler. Belirli dış kaynak–tehlikeli sink kalıpları ve riskli yapılandırmaları raporlar.
8. **UEFI parser:** FV/FFS/FMP yapısını sınır kontrolleriyle ayrıştırır, PE32/TE image section'larını çıkarır, TE'yi PE biçimine normalize eder, PI_STD EFI PBIT=4 ve EDK2 LZMA GUID section'larını güvenli bütçelerle açarak çıkarılabilir PE modüllerini Ghidra adapter'a yönlendirir. Tiano PBIT=5 ayrı decoder varyantıdır.
9. **Evidence and reporting:** Her analiz bileşeni kendi durumunu, hash'ini, uyarılarını ve bulgularını raporlar. Eksik veri, solver `UNKNOWN` veya bütçe aşımı temiz sonuç gibi yorumlanmaz.

## Başarı kapıları

Ghidra process exit code `0` tek başına yeterli değildir. Import hata metni olmamalı; NDJSON program kaydıyla başlamalı; fonksiyon begin/end sayıları ve eşleşmeleri geçerli olmalı; P-code kayıtları aktif fonksiyona ait olmalı; final summary ve sayaçlar tutarlı olmalıdır.

UEFI parser FV uzunluğu, header boyutu/checksum, FFS GUID, file/section boyutları ve FMP relative offset'lerini sınır kontrolleriyle doğrular. Desteklenen PI_STD ve EDK2 LZMA section'ları firmware-wide decompression bütçesi içinde açılır. Bilinmeyen processing-required GUID section'ları sessizce atılmaz; unresolved/partial uyarısı üretilir.

## Ölçekleme yaklaşımı

- NDJSON satır bazlı parse edilir.
- P-code operasyonları spool edilir ve işlenirken fonksiyon aralıkları diskten okunur.
- Ghidra Function nesneleri bir büyük toplu listeye alınmaz; sırayla işlenir.
- Script satırları üst sınırla okunur; tek dev satır RAM'i sınırsız büyütemez.
- CFG path-state, P-code capture, operasyon ziyareti ve bulgu üretimi bütçelidir. Bütçe aşımı `partial`/`inconclusive` olarak görünür.
- Firmware tree bileşenlerinde tekil hata bütün taramayı durdurmaz.

## Doğruluk ilkeleri

- API envanteri tek başına zafiyet değildir.
- Taint/source-to-sink bulguları statik adaydır; gerçek çağrı yolu, input kontrolü, sınır koşulu, ABI, privilege ve etki doğrulanmalıdır.
- CFG/SMT çözümü yalnızca desteklenen ifadelerde ve sınırlandırılmış yollar için kullanılır. `UNKNOWN` güvenli kabul edilmez.
- Script ön yüzü desteklenen gramer için AST kurar; tam dil grammar, type/scope veya cross-file interprocedural analiz iddiası taşımaz. Opaque syntax açıkça işaretlenir.
- Firmware analiz motoru dosya imajını inceler; hedef firmware'i çalıştırmaz.
- Parser fuzzing, firmware'in runtime execution-based fuzzing'i değildir.

## Test kapıları

- Release CTest; assertions enabled.
- Clang ASan/UBSan CTest ve leak detection.
- GCC `-Werror` Release build.
- UEFI parser ve script parser için Clang libFuzzer.
- Büyük NDJSON stream regression.
- Gerçek Ghidra/JDK ve temsilî firmware corpus'u ayrıca entegrasyon kabul testi olarak zorunludur.
