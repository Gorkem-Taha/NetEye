# NetEye — Teknik ve Ürün Spesifikasyonu (`SPEC.md`)

## 1. Amaç
**NetEye**, Linux, Windows ve Android (APK) üzerinde çalışan, Türkçe ve İngilizce destekli kapsamlı bir ağ envanteri, canlı gelen/giden trafik izleyici, risk renklendirmeli interaktif güvenlik duvarı, veri sızdırma (exfiltration) kalkanı ve gizlilik/anonimlik yöneticisidir.

- **Kullanım:** Başlangıçta kişisel proje, ileride ticari ürüne dönüşebilir.
- **Lisans & Bağımlılık Kuralı:** Ticari kullanım önünü kapatmamak için çekirdek ve bağımlılıklarda **GPL / AGPL (copyleft)** kod gömülmez; yalnızca **MIT, Apache-2.0, BSD, ISC veya MPL-2.0** uyumlu bağımlılıklar kullanılır (ör. WireGuard için `boringtun` BSD-3, Tor için `arti` MIT/Apache-2.0, DNS için `hickory-dns` MIT/Apache-2.0, Linux/Windows için native OS API'leri).

---

## 2. Teknoloji Stack'i ve Mimari

- **Uygulama Kabuğu:** Tauri v2 (tek arayüz kod tabanından Linux, Windows ve Android APK üretimi)
- **Backend / Çekirdek:** Rust Workspace (iki katmanlı güvenlik ayrımı: yetkili arka plan daemon + normal yetkili arayüz)
  - `crates/neteye-core` — Platformdan bağımsız veri modelleri, Yeşil/Sarı/Kırmızı risk skorlama motoru, kural değerlendirici, anormal upload / veri sızdırma dedektörü ve yerel tehdit listesi eşleştiricisi (tamamen birim test edilebilir).
  - `crates/neteye-platform` — İşletim sistemi ağ envanteri ve güvenlik duvarı adaptörleri (`linux`, `windows`, Faz 4'te `android`).
  - `crates/neteye-daemon` — Yetkili arka plan servisi (canlı bağlantı takibi, uygulama/IP/domain engelleme, yerel DoH/DoT DNS proxy, WireGuard/Tor tünel yönetimi, Kill-Switch, yerel IPC sunucusu).
  - `src-tauri` — Tauri v2 IPC komutları, daemon istemcisi, sistem tepsisi (system tray) ve anlık *"Bu işlemi sen mi yapıyorsun?"* onay penceresi.
- **Frontend / Arayüz:** React + TypeScript + Vite + Tailwind CSS
  - **Çoklu Dil (i18n):** `i18next` (`tr` ve `en`), sistem dilini otomatik algılama + tek tıkla anlık geçiş.
  - **Görselleştirme:** Canlı trafik tablosu, uygulama/adres engelleme anahtarları, anlık hız grafikleri ve ağ sağlık/güvenlik göstergeleri.
- **Doğrulama Komutları:**
  - Rust: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  - Frontend: `pnpm typecheck && pnpm lint && pnpm test`

```mermaid
flowchart TD
    UI["React + TS UI (TR / EN) + Tray & Alert Modal"] <--> Tauri["src-tauri (Tauri v2 Shell)"]
    Tauri <--> IPC["Local Authenticated IPC"]
    IPC <--> Daemon["neteye-daemon (Privileged Engine)"]
    Daemon --> Core["neteye-core (Risk Engine, Rules, Exfiltration Detector, Blocklists)"]
    Daemon --> Privacy["Privacy Stack (DoH/DoT, BoringTun WG, Arti Tor, Kill-Switch)"]
    Daemon --> Platform["neteye-platform (OS Adapters)"]
    Platform --> Linux["Linux (netlink, /proc/net, nftables/NFQUEUE, eBPF)"]
    Platform --> Windows["Windows (IP Helper API, ETW, Native WFP)"]
    Platform --> Android["Android (Faz 4: VpnService + Kotlin/Rust Plugin)"]
    Ext["Faz 5: Browser Extension (Chrome/Firefox)"] -.-> IPC
```

---

## 3. Renk Kodlama ve Risk Skorlama Sistemi

Her aktif bağlantı, süreç ve ağ olayı `neteye-core` risk motoru tarafından sürekli değerlendirilir:

- **Yeşil (Güvenli):** Doğrulanmış süreç ve ikili dosya hash'i, kullanıcının açıkça onayladığı kural, şifreli protokol (TLS/HTTPS/DoH/WireGuard), bilinen temiz hedef/ASN.
- **Sarı (Şüpheli):** İlk kez ağa çıkan uygulama, daha önce görülmemiş hedef domain/IP, şifresiz HTTP/cleartext trafik, imzasız ikili dosya, alışılmadık ülke/ASN veya normalin üzerinde arka plan bağlantısı.
- **Kırmızı (Yabancı / Tehlikeli):** Bilinen zararlı/C2/botnet/casus yazılım/tracker listesi eşleşmesi, cihaza gelen yetkisiz bağlantı veya port taraması, ani ve beklenmedik yüksek veri gönderimi (veri sızdırma/indirtme şüphesi), süreç hash değişimi (taklit uygulama), ARP spoofing / sahte gateway (MITM) tespiti.

---

## 4. Fazlı Yol Haritası

### Faz 0 — Proje İskeleti ve Temel Altyapı
- `~/projects/NetEye` reposu, Rust workspace (`neteye-core`, `neteye-platform`, `neteye-daemon`, `src-tauri`) + Tauri v2 + React/TS/Tailwind + `i18next` (TR/EN) iskeleti.
- İlk çalışan ekran: **Ağ Özeti** (aktif ağ arayüzleri, yerel IPv4/IPv6, MAC, varsayılan ağ geçidi, DNS sunucuları, bağlantı durumu) ve dil seçici.
- Tam çalışan doğrulama hattı (`cargo test`, `clippy`, `pnpm typecheck`, `eslint`, `vitest`).

### Faz 1 — Masaüstü Çekirdek: Derin Ağ Envanteri & Canlı Trafik Haritası (Linux & Windows)
1. **Aşırı Detaylı Ağ ve İnternet Bilgisi**
   - Tüm fiziksel ve sanal arayüzler (IPv4/IPv6, MAC, MTU, link hızı, RX/TX byte ve paket sayaçları, hata/drop istatistikleri).
   - Gateway, DHCP, aktif DNS sunucuları, routing tablosu ve ARP komşuluk tablosu.
   - Wi-Fi detayları (SSID, BSSID, frekans/kanal, sinyal gücü dBm, güvenlik protokolü — açık/WEP/WPA2/WPA3 uyarısı).
   - Kullanıcı açıkça tetiklediğinde dış IP, ISP, ASN, coğrafi bölge, gecikme (ping/jitter) ve DNS sızıntı testi.
2. **Canlı Giden & Gelen Trafik İzleyici**
   - Her aktif bağlantı için: uygulama/süreç adı, PID, dosya yolu, SHA-256 hash, yön (Giden / Gelen), yerel ve uzak IP:port, ters DNS / TLS SNI domain bilgisi, protokol (TCP/UDP), bağlantı durumu, anlık ve toplam indirme/yükleme hacmi.
   - Dinleyen (listening) açık portlar listesi ve hangi uygulamanın port açtığı.
3. **Risk Renklendirme Motoru (Yeşil / Sarı / Kırmızı)**
   - Offline güncellenebilir tehdit/tracker/zararlı IP-domain listeleri + davranışsal kurallar.

### Faz 2 — İnteraktif Güvenlik Duvarı & Veri Sızdırma Kalkanı (Linux & Windows)
1. **Tek Tıkla Bağlantı Kesme ve Kural Yönetimi**
   - Uygulama bazlı, domain bazlı, IP/CIDR bazlı ve port bazlı anında engelleme veya izin verme.
   - Linux: native `nftables` / `NFQUEUE` (GPL araç gömmeden netlink üzerinden).
   - Windows: native **Windows Filtering Platform (WFP)** servisi.
2. **İnteraktif Onay ("Bu İşlemi Sen mi Yapıyorsun?")**
   - Şu durumlarda bağlantı geçici duraklatılır ve kullanıcıya anlık onay penceresi gösterilir:
     - Bilinmeyen/yeni bir uygulamanın ilk ağ erişimi,
     - Cihaza dışarıdan/yerel ağdan gelen beklenmedik bağlantı veya dosya/veri çekme girişimi,
     - Bir sürecin arka planda bilinmeyen hedefe eşik üstü veri göndermesi (veri sızdırma / exfiltration şüphesi).
   - Seçenekler: *"Evet, Benim (Tek Sefer / Kalıcı İzin)"* veya *"Hayır, Ben Değilim — Tamamen Engelle"* (+ opsiyonel süreci anında sonlandırma).
3. **Ekstra Ağ Güvenliği Özellikleri**
   - **Acil Durum Kill-Switch (Panic Button):** Tek tıkla (ve kısayolla) tüm ağ trafiğini kesme.
   - **Yerel Ağ Saldırı Koruması:** ARP spoofing / MAC değişimi (MITM) ve güvensiz/sahte Wi-Fi uyarıları.
   - **Süreç Bütünlüğü Kontrolü:** İzinli bir uygulamanın ikili dosya hash'i değiştiğinde izni otomatik iptal edip yeniden sorma.

### Faz 3 — Gizlilik ve Anonimlik Kalkanı (DNS, WireGuard, Tor, Sızıntı Koruması)
1. **Şifreli DNS (DoH / DoT) ve Tracker Engelleme**
   - Yerel DNS proxy (`hickory-dns`), tüm cihaz DNS isteklerini şifreli kanala zorlar; reklam, izleyici, telemetri ve zararlı domainleri engeller.
2. **Gerçek IP Gizleme (Sunucu Maliyeti Olmadan)**
   - **WireGuard Profili (`boringtun`):** Kullanıcının kendi WireGuard yapılandırmasını içe aktarıp yönetmesi + uygulama bazlı tünel (split tunneling).
   - **Yerleşik Tor Modu (`arti`):** Tek tıkla seçili uygulamaları veya tüm cihazı Tor ağı üzerinden çıkarma.
3. **Strict Kill-Switch ve Sızıntı Engelleme**
   - Tünel/Tor koptuğu anda gerçek IP sızmasını önlemek için trafiği anında bloke etme; DNS ve IPv6 sızıntı engelleme.

### Faz 4 — Android APK
- Tauri v2 Android hedefi + Kotlin/Rust plugin katmanı.
- **Root'suz Mod (Varsayılan):** Android `VpnService` tabanlı yerel tünel ile uygulama bazlı internet kesme, canlı trafik + Yeşil/Sarı/Kırmızı risk ekranı, DoH/DoT tracker engelleme, yeni/şüpheli bağlantı bildirimi ve aynı tünel içinde WireGuard/Tor çıkışı (harici VPN çakışması olmadan).
- **Root'lu Mod (Opsiyonel):** Cihazda root varsa ekstra arayüz/socket ve `iptables`/`nftables` tanılama desteği.

### Faz 5 — Yardımcı Tarayıcı Eklentisi (Chrome / Firefox)
- Web sitesi katmanında WebRTC IP sızıntısı engelleme, tarayıcı parmak izi (Canvas, Audio, WebGL, Font) sertleştirme, URL takip parametrelerini temizleme ve yerel Native Messaging/IPC üzerinden NetEye masaüstü uygulamasıyla eşgüdümlü çalışma.

---

## 5. Güvenlik, Yetki ve Gizlilik İlkeleri
- **Çevrimdışı-Öncelikli (Offline-First):** Kullanıcı trafik logları, bağlantı geçmişi ve kurallar tamamen yerel cihazda saklanır; hiçbir telemetri veya analiz sunucusuna veri gönderilmez.
- **Şeffaf Dış İstekler:** Tehdit listesi güncellemesi veya dış IP/ASN testi yalnızca kullanıcı açıkça izin verdiğinde ve görünür biçimde yapılır.
- **En Az Yetki:** Arayüz normal kullanıcı haklarıyla çalışır; ağ engelleme/paket yakalama yalnızca izole `neteye-daemon` servisi tarafından yürütülür. Yetki verilmediğinde uygulama çökmez, salt-okunur izleme modunda çalışır ve ne için yetki gerektiğini açıklar.
- **Kasa ve Proje Takibi:** `~/projects/NetEye` reposu + `~/OWogBrain/20-Projects/NetEye/Status.md`.
- **v1.0 Üretim Yol Haritası:** Faz 0–5 beta temelinin üzerine inşa edilen v1.0 fazlı üretim planı (Kalıcı Daemon + IPC, System Tray, Gerçek DoH/DoT, Domain/Org Zenginleştirme, Gerçek Çekirdek Firewall, UX/Geçmiş, Android `smoltcp`, Dağıtım) için bkz. [`docs/ROADMAP_V1.md`](./docs/ROADMAP_V1.md).
