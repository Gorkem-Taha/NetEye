import type { LiveConnection } from "../types/network";

export type ExplainerLang = "en" | "tr";

export interface LocalizedText {
  en: string;
  tr: string;
}

export interface InfoTipContent {
  title: LocalizedText;
  body: LocalizedText;
  tip?: LocalizedText;
}

export type InfoTipTopic =
  | "gateway"
  | "dns"
  | "arp"
  | "mtu"
  | "riskLevels"
  | "openPorts"
  | "bindScope"
  | "tcpStates"
  | "sha256"
  | "killSwitch"
  | "primaryInterface"
  | "protectionMode"
  | "encryption"
  | "serviceAtlas";

export interface TcpStateExplanation {
  state: string;
  label: LocalizedText;
  summary: LocalizedText;
  isNormal: boolean;
}

export interface PortServiceExplanation {
  name: string;
  category: string;
  encrypted: boolean;
  plainSummary: LocalizedText;
  safetyNote: LocalizedText;
}

export interface KnownAppExplanation {
  recognized: boolean;
  displayName: string;
  role: LocalizedText;
  plainSummary: LocalizedText;
  typicalBehavior: LocalizedText;
}

export type GlossaryCategory = "basics" | "states" | "risks" | "protection";

export interface GlossaryEntry {
  id: string;
  category: GlossaryCategory;
  term: LocalizedText;
  shortTag?: string;
  summary: LocalizedText;
  example?: LocalizedText;
  actionTip?: LocalizedText;
}

export function resolveLang(language: string): ExplainerLang {
  return language.toLowerCase().startsWith("tr") ? "tr" : "en";
}

export const INFO_TIPS: Record<InfoTipTopic, InfoTipContent> = {
  gateway: {
    title: {
      en: "Default Gateway (Your Router)",
      tr: "Varsayılan Ağ Geçidi (Modem / Router)",
    },
    body: {
      en: "This is the local IP address of your router or modem. Every packet leaving your home or office network passes through this address first.",
      tr: "Bu adres modeminizin veya yönlendiricinizin (router) yerel IP adresidir. Bilgisayarınızdan internete çıkan tüm trafik önce bu kapıdan geçer.",
    },
    tip: {
      en: "On most home networks this looks like 192.168.1.1 or 10.0.0.1.",
      tr: "Ev ağlarında genellikle 192.168.1.1 veya 10.0.0.1 şeklindedir.",
    },
  },
  dns: {
    title: {
      en: "DNS Servers (Internet Phonebook)",
      tr: "DNS Sunucuları (İnternetin Telefon Rehberi)",
    },
    body: {
      en: "DNS translates human website names like github.com into numeric IP addresses. Plain DNS (port 53) can be read by your Wi-Fi router or ISP.",
      tr: "DNS, github.com gibi site isimlerini bilgisayarların anladığı IP adreslerine çevirir. Şifresiz standart DNS (port 53) yerel ağda veya internet sağlayıcınız tarafından görülebilir.",
    },
    tip: {
      en: "Use Encrypted DNS (DoH/DoT) in Privacy & Tunnel to hide lookups and block trackers.",
      tr: "Gizlilik & Tünel sekmesinden Şifreli DNS (DoH/DoT) açarak sorgularınızı gizleyebilir ve izleyicileri engelleyebilirsiniz.",
    },
  },
  arp: {
    title: {
      en: "ARP (Local Device Directory)",
      tr: "ARP (Yerel Ağ Cihaz Rehberi)",
    },
    body: {
      en: "ARP maps local IP addresses on your Wi-Fi/LAN to hardware MAC addresses. If two different IPs claim the same MAC address, someone may be intercepting traffic (ARP spoofing).",
      tr: "ARP, aynı Wi-Fi veya kablo ağındaki IP adreslerini cihazların fiziksel MAC adresleriyle eşleştirir. İki farklı IP aynı MAC adresini kullanıyorsa ağda trafik dinleme (ARP sahteciliği) olabilir.",
    },
  },
  mtu: {
    title: {
      en: "MTU (Maximum Packet Size)",
      tr: "MTU (En Büyük Paket Boyutu)",
    },
    body: {
      en: "MTU is the largest single data packet (in bytes) an adapter can send without splitting it. Standard Ethernet/Wi-Fi uses 1500; VPN tunnels like WireGuard use ~1420.",
      tr: "MTU, bir ağ kartının tek seferde bölmeden gönderebileceği en büyük veri paketi boyutudur (bayt). Standart Wi-Fi/Ethernet için 1500, WireGuard VPN için genelde 1420'dir.",
    },
  },
  riskLevels: {
    title: {
      en: "Green / Yellow / Red Risk Bands",
      tr: "Yeşil / Sarı / Kırmızı Risk Seviyeleri",
    },
    body: {
      en: "Green (Safe) = encrypted, recognized, normal traffic. Yellow (Suspicious) = unencrypted, exposed port, or unexpected peer worth checking. Red (Danger) = threat-list match, high-risk port, or tampered binary.",
      tr: "Yeşil (Güvenli) = şifreli, tanınan ve normal trafik. Sarı (Şüpheli) = şifresiz bağlantı, ağa açık port veya kontrol edilmesi gereken durum. Kırmızı (Tehlikeli) = tehdit listesi eşleşmesi, yüksek riskli port veya değiştirilmiş dosya.",
    },
  },
  openPorts: {
    title: {
      en: "Open (Listening) Ports",
      tr: "Açık (Dinleyen) Portlar",
    },
    body: {
      en: "A listening port is a door an app keeps open waiting for incoming connections. Services like databases should only listen locally; exposed doors can be reached by other devices on your network.",
      tr: "Dinleyen port, bir uygulamanın dışarıdan gelen bağlantıları beklemek için açık tuttuğu kapıdır. Veritabanları gibi servisler yalnızca bilgisayarınıza kapalı olmalı; ağa açık kapılara aynı ağdaki diğer cihazlar ulaşabilir.",
    },
  },
  bindScope: {
    title: {
      en: "0.0.0.0 vs 127.0.0.1 (Exposure)",
      tr: "0.0.0.0 ve 127.0.0.1 Farkı",
    },
    body: {
      en: "127.0.0.1 or ::1 (Local-only) means ONLY apps on your own computer can reach the port. 0.0.0.0 or :: (Exposed) means other devices on your Wi-Fi, LAN, or internet can try to connect.",
      tr: "127.0.0.1 veya ::1 (Yalnızca Yerel) sadece kendi bilgisayarınızdaki uygulamaların erişebileceği anlamına gelir. 0.0.0.0 veya :: (Ağa Açık) aynı Wi-Fi veya ağdaki başka cihazların da bağlanabilmesi demektir.",
    },
    tip: {
      en: "If you don't recognize an Exposed port, click Block Port.",
      tr: "Tanımadığınız bir Ağa Açık port görürseniz Portu Kes düğmesiyle kapatabilirsiniz.",
    },
  },
  tcpStates: {
    title: {
      en: "Connection States (ESTABLISHED, TIME_WAIT…)",
      tr: "Bağlantı Durumları (ESTABLISHED, TIME_WAIT…)",
    },
    body: {
      en: "ESTABLISHED = actively exchanging data right now. SYN_SENT = trying to connect. TIME_WAIT / CLOSE_WAIT = finished and closing cleanly. LISTEN = waiting for incoming connections.",
      tr: "ESTABLISHED = şu anda aktif veri alışverişi var. SYN_SENT = bağlanmaya çalışıyor. TIME_WAIT / CLOSE_WAIT = işlem bitti, bağlantı kapanıyor. LISTEN = gelen bağlantı bekliyor.",
    },
  },
  sha256: {
    title: {
      en: "SHA-256 Binary Fingerprint",
      tr: "SHA-256 Dosya Parmak İzi",
    },
    body: {
      en: "A unique cryptographic ID calculated from an app's executable file. If an app is silently modified by malware, its SHA-256 changes immediately and NetEye alerts you.",
      tr: "Bir program dosyasının benzersiz dijital parmak izidir. Zararlı bir yazılım programı gizlice değiştirirse SHA-256 değeri anında değişir ve NetEye sizi uyarır.",
    },
  },
  killSwitch: {
    title: {
      en: "Emergency Kill-Switch (Ctrl+Shift+K)",
      tr: "Acil Kill-Switch (Ctrl+Shift+K)",
    },
    body: {
      en: "Immediately blocks ALL inbound and outbound internet and local-network traffic, keeping only internal loopback (127.0.0.1) alive. Use it if you spot suspicious data exfiltration.",
      tr: "Tüm gelen ve giden internet ve yerel ağ trafiğini anında keser; yalnızca bilgisayar içi (127.0.0.1) iletişim açık kalır. Şüpheli bir veri sızdırma gördüğünüzde panik düğmesi olarak kullanın.",
    },
  },
  primaryInterface: {
    title: {
      en: "Primary Network Adapter",
      tr: "Birincil Ağ Bağdaştırıcısı",
    },
    body: {
      en: "The main Wi-Fi or Ethernet card currently carrying your internet traffic, along with your device's private IP address on the local network.",
      tr: "İnternet trafiğinizi şu an taşıyan ana Wi-Fi veya kablolu (Ethernet) ağ kartı ve yerel ağdaki özel IP adresiniz.",
    },
  },
  protectionMode: {
    title: {
      en: "Protection & Enforcement Mode",
      tr: "Koruma ve Uygulama Modu",
    },
    body: {
      en: "Standalone mode monitors traffic and manages rules locally. Connecting the privileged neteye-daemon enables live OS kernel firewall enforcement.",
      tr: "Bağımsız mod trafiği izler ve kuralları yerelde yönetir. Yetkili neteye-daemon bağlandığında kurallar işletim sistemi çekirdeğinde anlık uygulanır.",
    },
  },
  encryption: {
    title: {
      en: "Encrypted vs Cleartext Traffic",
      tr: "Şifreli ve Şifresiz Trafik",
    },
    body: {
      en: "Encrypted connections (HTTPS/443, SSH/22, DoT/853) scramble data so Wi-Fi eavesdroppers cannot read it. Cleartext (HTTP/80, FTP/21, Telnet/23) sends data in readable text.",
      tr: "Şifreli bağlantılar (HTTPS/443, SSH/22, DoT/853) veriyi karıştırarak ağdaki dinleyicilerin okumasını engeller. Şifresiz (HTTP/80, FTP/21, Telnet/23) veriyi açık metin gönderir.",
    },
  },
  serviceAtlas: {
    title: {
      en: "Apps & Services Atlas",
      tr: "Uygulama ve Servis Atlası",
    },
    body: {
      en: "Groups live network activity in two ways: see which apps are using a specific internet service (like HTTPS, DNS, or SSH), or pick an app to see every service it touches.",
      tr: "Canlı ağ trafiğini iki farklı açıdan özetler: belirli bir internet servisini (HTTPS, DNS, SSH gibi) hangi uygulamaların kullandığını veya tek bir uygulamanın hangi servislere bağlandığını görün.",
    },
  },
};

const TCP_STATES: Record<string, TcpStateExplanation> = {
  ESTABLISHED: {
    state: "ESTABLISHED",
    label: { en: "Active Connection", tr: "Aktif Bağlantı" },
    summary: {
      en: "Data is actively flowing between your app and the remote server right now.",
      tr: "Uygulamanız ile uzak sunucu arasında şu anda aktif veri alışverişi yapılıyor.",
    },
    isNormal: true,
  },
  LISTEN: {
    state: "LISTEN",
    label: { en: "Waiting for Connections", tr: "Bağlantı Bekliyor" },
    summary: {
      en: "An app opened a port and is waiting for incoming connection requests.",
      tr: "Bir uygulama port açmış ve dışarıdan veya yerelden gelecek bağlantıları bekliyor.",
    },
    isNormal: true,
  },
  SYN_SENT: {
    state: "SYN_SENT",
    label: { en: "Connecting…", tr: "Bağlanıyor…" },
    summary: {
      en: "Your device sent a connection request and is waiting for the remote server to reply.",
      tr: "Cihazınız bağlantı isteği gönderdi ve uzak sunucudan yanıt bekliyor.",
    },
    isNormal: true,
  },
  SYN_RECV: {
    state: "SYN_RECV",
    label: { en: "Incoming Handshake", tr: "Gelen El Sıkışma" },
    summary: {
      en: "A remote device requested a connection and the handshake is completing.",
      tr: "Uzak bir cihaz bağlantı istedi ve bağlantı kurulumu tamamlanıyor.",
    },
    isNormal: false,
  },
  TIME_WAIT: {
    state: "TIME_WAIT",
    label: { en: "Closing Cleanly", tr: "Temiz Kapanış" },
    summary: {
      en: "The connection already finished; the OS holds it briefly so late packets do not collide.",
      tr: "Bağlantı tamamlandı; işletim sistemi geciken paketler karışmasın diye kısa süre bekletiyor.",
    },
    isNormal: true,
  },
  CLOSE_WAIT: {
    state: "CLOSE_WAIT",
    label: { en: "Waiting for App to Close", tr: "Uygulamanın Kapatması Bekleniyor" },
    summary: {
      en: "The remote server closed its side; the local app has not released the socket yet.",
      tr: "Uzak sunucu bağlantıyı kapattı; yerel uygulama soketi henüz serbest bırakmadı.",
    },
    isNormal: true,
  },
  FIN_WAIT1: {
    state: "FIN_WAIT1",
    label: { en: "Disconnecting", tr: "Bağlantı Kesiliyor" },
    summary: {
      en: "Your app asked to close the connection and is waiting for confirmation.",
      tr: "Uygulamanız bağlantıyı kapatma isteği gönderdi, onay bekliyor.",
    },
    isNormal: true,
  },
  FIN_WAIT2: {
    state: "FIN_WAIT2",
    label: { en: "Finishing Close", tr: "Kapanış Tamamlanıyor" },
    summary: {
      en: "Waiting for the remote server's final close signal.",
      tr: "Uzak sunucudan son kapanış sinyali bekleniyor.",
    },
    isNormal: true,
  },
  LAST_ACK: {
    state: "LAST_ACK",
    label: { en: "Final Close Ack", tr: "Son Kapanış Onayı" },
    summary: {
      en: "Waiting for the last acknowledgement before removing the socket.",
      tr: "Soket tamamen silinmeden önce son onay paketi bekleniyor.",
    },
    isNormal: true,
  },
  UNCONN: {
    state: "UNCONN",
    label: { en: "Stateless UDP", tr: "Durumsuz UDP" },
    summary: {
      en: "UDP does not establish a persistent session; packets are sent directly.",
      tr: "UDP kalıcı oturum kurmaz; paketler doğrudan hedefe gönderilir.",
    },
    isNormal: true,
  },
};

export function explainTcpState(
  state: string,
  lang: ExplainerLang,
): { label: string; summary: string; isNormal: boolean } {
  const key = state.trim().toUpperCase();
  const entry = TCP_STATES[key];
  if (entry) {
    return {
      label: entry.label[lang],
      summary: entry.summary[lang],
      isNormal: entry.isNormal,
    };
  }
  return {
    label: key || "ACTIVE",
    summary:
      lang === "tr"
        ? `Soket şu anda "${key || "ACTIVE"}" durumunda bulunuyor.`
        : `The network socket is currently in "${key || "ACTIVE"}" state.`,
    isNormal: true,
  };
}

const PORT_SERVICES: Record<number, PortServiceExplanation> = {
  443: {
    name: "HTTPS / QUIC",
    category: "web",
    encrypted: true,
    plainSummary: {
      en: "Encrypted web communication used by browsers, APIs, and modern apps to protect passwords and pages in transit.",
      tr: "Tarayıcıların, modern uygulamaların ve web sitelerinin verileri şifreleyerek güvenle aktarmak için kullandığı standart servis.",
    },
    safetyNote: {
      en: "Normal for browsers and most legitimate apps. Still watch out for unrecognized background executables.",
      tr: "Tarayıcılar ve bilindik uygulamalar için tamamen normaldir. Yine de tanımadığınız arka plan programlarına dikkat edin.",
    },
  },
  80: {
    name: "HTTP",
    category: "web",
    encrypted: false,
    plainSummary: {
      en: "Unencrypted web traffic. Anything sent over port 80 can be read or modified on public Wi-Fi.",
      tr: "Şifresiz web trafiği. Port 80 üzerinden gönderilen veriler ortak Wi-Fi ağlarında okunabilir veya değiştirilebilir.",
    },
    safetyNote: {
      en: "Older update checks sometimes use HTTP, but sensitive apps should never use it.",
      tr: "Bazı eski güncelleme kontrolleri hâlâ HTTP kullanabilir ancak hassas veriler için güvenli değildir.",
    },
  },
  53: {
    name: "DNS",
    category: "dns",
    encrypted: false,
    plainSummary: {
      en: "Domain Name System — translates website addresses (like github.com) into numeric IPs so apps know where to connect.",
      tr: "Alan Adı Sistemi — site isimlerini (github.com gibi) IP adreslerine çevirerek uygulamaların nereye bağlanacağını bulmasını sağlar.",
    },
    safetyNote: {
      en: "Essential for internet access, usually handled by your OS resolver (systemd-resolved). Plain port 53 is unencrypted; prefer DoH/DoT.",
      tr: "İnternet için gereklidir ve genelde sistem servisi tarafından kullanılır. Ancak port 53 şifresizdir; DoH/DoT tercih edin.",
    },
  },
  853: {
    name: "DNS over TLS (DoT)",
    category: "dns",
    encrypted: true,
    plainSummary: {
      en: "Encrypted DNS lookup channel that hides which websites you visit from local network observers.",
      tr: "Hangi sitelere girdiğinizi yerel ağdaki dinleyicilerden gizleyen şifreli DNS sorgu kanalı.",
    },
    safetyNote: {
      en: "Recommended privacy-protecting service.",
      tr: "Gizliliği koruyan önerilen güvenli servistir.",
    },
  },
  22: {
    name: "SSH",
    category: "remote",
    encrypted: true,
    plainSummary: {
      en: "Secure Shell — encrypted remote terminal and file transfer to servers or local network machines.",
      tr: "Güvenli Kabuk (SSH) — sunuculara veya yerel ağdaki cihazlara şifreli uzaktan komut satırı ve dosya aktarımı sağlar.",
    },
    safetyNote: {
      en: "Safe when you connect outbound to your own servers. An exposed inbound SSH port should be disabled if you don't need remote login.",
      tr: "Kendi sunucunuza bağlanırken güvenlidir. Uzaktan giriş ihtiyacınız yoksa dışa açık gelen SSH portunu kapatmanız önerilir.",
    },
  },
  21: {
    name: "FTP",
    category: "file",
    encrypted: false,
    plainSummary: {
      en: "Legacy unencrypted file transfer protocol that sends usernames and passwords in plain text.",
      tr: "Kullanıcı adı ve parolaları açık metin gönderen eski, şifresiz dosya aktarım protokolü.",
    },
    safetyNote: {
      en: "Avoid on untrusted networks; use SFTP (port 22) instead.",
      tr: "Güvenilmeyen ağlarda kullanmayın; yerine şifreli SFTP (port 22) tercih edin.",
    },
  },
  23: {
    name: "Telnet",
    category: "remote",
    encrypted: false,
    plainSummary: {
      en: "Obsolete unencrypted remote console protocol frequently abused by malware and IoT worms.",
      tr: "Zararlı yazılımların sıkça hedef aldığı çok eski ve şifresiz uzaktan erişim protokolü.",
    },
    safetyNote: {
      en: "High risk — block unless debugging legacy offline hardware.",
      tr: "Yüksek risk — eski çevrimdışı donanım testi dışında mutlaka engelleyin.",
    },
  },
  25: {
    name: "SMTP",
    category: "mail",
    encrypted: false,
    plainSummary: {
      en: "Standard email delivery port. Unexpected outbound port 25 traffic from a desktop can indicate spam malware.",
      tr: "Standart e-posta gönderim portu. Kişisel bir bilgisayardan habersiz port 25 trafiği spam zararlısına işaret edebilir.",
    },
    safetyNote: {
      en: "Mail clients usually use encrypted ports 465 or 587 instead.",
      tr: "E-posta uygulamaları genellikle bunun yerine şifreli 465 veya 587 portlarını kullanır.",
    },
  },
  465: {
    name: "SMTPS",
    category: "mail",
    encrypted: true,
    plainSummary: {
      en: "Encrypted outgoing email submission used by desktop mail apps like Thunderbird.",
      tr: "Thunderbird gibi e-posta uygulamalarının kullandığı şifreli e-posta gönderim servisi.",
    },
    safetyNote: {
      en: "Normal when using an email client.",
      tr: "E-posta istemcisi kullanırken normaldir.",
    },
  },
  587: {
    name: "SMTP Submission",
    category: "mail",
    encrypted: true,
    plainSummary: {
      en: "Modern authenticated email submission port (usually upgraded with STARTTLS encryption).",
      tr: "Kimlik doğrulamalı modern e-posta gönderim portu (genellikle STARTTLS ile şifrelenir).",
    },
    safetyNote: {
      en: "Normal for email apps.",
      tr: "E-posta uygulamaları için normaldir.",
    },
  },
  993: {
    name: "IMAPS",
    category: "mail",
    encrypted: true,
    plainSummary: {
      en: "Encrypted mailbox synchronization for downloading and reading emails securely.",
      tr: "E-postaları güvenle indirmek ve eşitlemek için şifreli posta kutusu bağlantısı.",
    },
    safetyNote: {
      en: "Normal for desktop email clients.",
      tr: "E-posta istemcileri için normaldir.",
    },
  },
  123: {
    name: "NTP",
    category: "system",
    encrypted: false,
    plainSummary: {
      en: "Network Time Protocol — keeps your computer clock synchronized with internet time servers.",
      tr: "Ağ Zaman Protokolü — bilgisayarınızın saatini internet zaman sunucularıyla otomatik eşitler.",
    },
    safetyNote: {
      en: "Completely normal background OS maintenance.",
      tr: "İşletim sisteminin normal saat eşitleme servisidir.",
    },
  },
  5353: {
    name: "mDNS / Bonjour",
    category: "system",
    encrypted: false,
    plainSummary: {
      en: "Local network discovery used to find printers, AirDrop/Chromecast devices, and .local hosts on your Wi-Fi.",
      tr: "Aynı Wi-Fi ağındaki yazıcıları, akıllı TV'leri ve .local cihazları otomatik bulmak için kullanılan yerel keşif servisi.",
    },
    safetyNote: {
      en: "Normal on home/office LANs. Stays inside your local network.",
      tr: "Ev ve ofis ağlarında normaldir; yalnızca yerel ağ içinde çalışır.",
    },
  },
  631: {
    name: "CUPS Printing",
    category: "system",
    encrypted: false,
    plainSummary: {
      en: "Local printing service managing USB and Wi-Fi printers.",
      tr: "USB ve Wi-Fi yazıcıları yöneten yerel yazdırma servisi.",
    },
    safetyNote: {
      en: "Safe when bound to localhost (127.0.0.1 / ::1).",
      tr: "Yalnızca yerel makineye (127.0.0.1 / ::1) bağlıyken güvenlidir.",
    },
  },
  445: {
    name: "SMB File Sharing",
    category: "file",
    encrypted: false,
    plainSummary: {
      en: "Windows/LAN shared folders and network drives (Samba/SMB).",
      tr: "Yerel ağda paylaşılan klasörler ve ağ sürücüleri için dosya paylaşım servisi (SMB/Samba).",
    },
    safetyNote: {
      en: "Never expose port 445 to public Wi-Fi or the internet — frequently targeted by ransomware.",
      tr: "Ortak Wi-Fi veya internete asla açık olmamalıdır; fidye yazılımlarının başlıca hedefidir.",
    },
  },
  3389: {
    name: "RDP (Remote Desktop)",
    category: "remote",
    encrypted: true,
    plainSummary: {
      en: "Remote Desktop Protocol for controlling a computer's screen over the network.",
      tr: "Bir bilgisayarın ekranını ağ üzerinden uzaktan kontrol etmeye yarayan Uzak Masaüstü servisi.",
    },
    safetyNote: {
      en: "Keep closed unless actively used over a VPN.",
      tr: "VPN üzerinden aktif kullanmıyorsanız kapalı tutun.",
    },
  },
  5432: {
    name: "PostgreSQL",
    category: "database",
    encrypted: false,
    plainSummary: {
      en: "PostgreSQL database server, typically run locally by developers.",
      tr: "Genellikle geliştiricilerin yerelde çalıştırdığı PostgreSQL veritabanı sunucusu.",
    },
    safetyNote: {
      en: "Safe on 127.0.0.1; risky if exposed on 0.0.0.0.",
      tr: "127.0.0.1 üzerinde güvenlidir; 0.0.0.0 ile ağa açıksa risk oluşturur.",
    },
  },
  3306: {
    name: "MySQL / MariaDB",
    category: "database",
    encrypted: false,
    plainSummary: {
      en: "MySQL or MariaDB relational database service.",
      tr: "MySQL veya MariaDB veritabanı servisi.",
    },
    safetyNote: {
      en: "Keep bound to localhost during local development.",
      tr: "Yerel geliştirme sırasında yalnızca localhost'a bağlı tutun.",
    },
  },
  6379: {
    name: "Redis",
    category: "database",
    encrypted: false,
    plainSummary: {
      en: "In-memory cache and data store used by web and backend apps.",
      tr: "Web ve arka uç uygulamalarının kullandığı bellek içi önbellek servisi.",
    },
    safetyNote: {
      en: "Should only listen on 127.0.0.1.",
      tr: "Yalnızca 127.0.0.1 adresinde dinlemelidir.",
    },
  },
  51820: {
    name: "WireGuard VPN",
    category: "vpn",
    encrypted: true,
    plainSummary: {
      en: "Fast modern encrypted VPN tunnel protecting your IP address and traffic.",
      tr: "IP adresinizi ve tüm ağ trafiğinizi koruyan modern, hızlı ve şifreli VPN tüneli.",
    },
    safetyNote: {
      en: "Safe when connected to your own WireGuard server.",
      tr: "Kendi WireGuard sunucunuza bağlıyken güvenlidir.",
    },
  },
  9050: {
    name: "Tor SOCKS5",
    category: "vpn",
    encrypted: true,
    plainSummary: {
      en: "Local Tor anonymity proxy routing app traffic through multi-hop encrypted relays.",
      tr: "Uygulama trafiğini çok katmanlı şifreli düğümlerden geçiren yerel Tor anonimlik vekili.",
    },
    safetyNote: {
      en: "Normal when Tor Mode is enabled; should stay bound to 127.0.0.1.",
      tr: "Tor Modu açıkken normaldir; yalnızca 127.0.0.1 üzerinde çalışmalıdır.",
    },
  },
  4444: {
    name: "Suspicious / Reverse Shell (4444)",
    category: "suspicious",
    encrypted: false,
    plainSummary: {
      en: "Commonly abused default port for Metasploit payloads, backdoors, and unauthorized remote shells.",
      tr: "Metasploit, arka kapı (backdoor) ve yetkisiz uzaktan erişim araçlarının sıkça kullandığı yüksek riskli port.",
    },
    safetyNote: {
      en: "Danger! Unless you intentionally run a local test tool, block this app and port immediately.",
      tr: "Tehlikeli! Bilinçli bir yerel test yapmıyorsanız bu uygulamayı ve portu hemen engelleyin.",
    },
  },
  1337: {
    name: "Suspicious Port (1337)",
    category: "suspicious",
    encrypted: false,
    plainSummary: {
      en: "Non-standard port frequently seen in malware command-and-control beacons or unauthorized shells.",
      tr: "Zararlı yazılım komuta-kontrol bağlantılarında sık görülen standart dışı port.",
    },
    safetyNote: {
      en: "Verify the owning app immediately and block if unknown.",
      tr: "Bağlantıyı açan uygulamayı hemen doğrulayın; tanımıyorsanız engelleyin.",
    },
  },
  6667: {
    name: "IRC / Botnet Port (6667)",
    category: "suspicious",
    encrypted: false,
    plainSummary: {
      en: "Unencrypted Internet Relay Chat port — legitimate only if you actively use an IRC chat client; otherwise often used by botnets.",
      tr: "Şifresiz IRC sohbet portu — aktif bir IRC sohbet istemcisi kullanmıyorsanız botnet bağlantısı olabilir.",
    },
    safetyNote: {
      en: "Block if you are not running an IRC client.",
      tr: "IRC sohbet uygulaması kullanmıyorsanız engelleyin.",
    },
  },
};

export function explainPortService(
  port: number,
  protocol: string | undefined,
  lang: ExplainerLang,
): {
  name: string;
  category: string;
  encrypted: boolean;
  plainSummary: string;
  safetyNote: string;
} {
  const proto = (protocol ?? "").toLowerCase();
  if (port === 443 && proto.startsWith("udp")) {
    return {
      name: "QUIC / HTTP3 (443)",
      category: "web",
      encrypted: true,
      plainSummary:
        lang === "tr"
          ? "Modern tarayıcıların (Firefox, Chrome) web sitelerini daha hızlı ve şifreli açmak için UDP 443 üzerinde kullandığı yeni nesil HTTPS protokolü."
          : "Modern encrypted web transport (HTTP/3 over UDP 443) used by browsers for faster page loads.",
      safetyNote:
        lang === "tr"
          ? "Tarayıcılar için tamamen normal ve şifrelidir."
          : "Completely normal and encrypted for web browsers.",
    };
  }

  const found = PORT_SERVICES[port];
  if (found) {
    return {
      name: found.name,
      category: found.category,
      encrypted: found.encrypted,
      plainSummary: found.plainSummary[lang],
      safetyNote: found.safetyNote[lang],
    };
  }

  if (port >= 3000 && port <= 9000) {
    return {
      name: `App / Dev Service (:${port})`,
      category: "other",
      encrypted: port === 8443,
      plainSummary:
        lang === "tr"
          ? `Port ${port}, genellikle web uygulamaları, yerel geliştirme sunucuları veya özel uygulama servisleri için kullanılır.`
          : `Port ${port} is commonly used by custom web services, APIs, or local developer tools.`,
      safetyNote:
        lang === "tr"
          ? "Bu portu kullanan uygulamayı tanıyıp tanımadığınızı kontrol edin."
          : "Check whether you recognize the application using this port.",
    };
  }

  return {
    name: `Port ${port}`,
    category: "other",
    encrypted: false,
    plainSummary:
      lang === "tr"
        ? `Port ${port}, standart olarak tanımlı olmayan özel bir ağ servisi veya uygulama bağlantısıdır.`
        : `Port ${port} is a custom or non-standard network service port.`,
    safetyNote:
      lang === "tr"
        ? "Uygulama adını ve dosya yolunu kontrol edin; tanımıyorsanız tek tıkla engelleyebilirsiniz."
        : "Verify the owning app and binary path; block it if unrecognized.",
  };
}

interface KnownAppRecord {
  displayName: string;
  role: LocalizedText;
  plainSummary: LocalizedText;
  typicalBehavior: LocalizedText;
}

const KNOWN_APPS: Record<string, KnownAppRecord> = {
  firefox: {
    displayName: "Mozilla Firefox",
    role: { en: "Web Browser", tr: "Web Tarayıcısı" },
    plainSummary: {
      en: "Your web browser loading pages, videos, extensions, and encrypted HTTPS/QUIC requests.",
      tr: "Web sitelerini, videoları ve eklentileri yükleyen internet tarayıcınız.",
    },
    typicalBehavior: {
      en: "Normally connects to HTTPS (443), QUIC (UDP 443), and occasionally HTTP (80).",
      tr: "Normalde HTTPS (443), QUIC (UDP 443) ve nadiren HTTP (80) portlarına bağlanır.",
    },
  },
  chrome: {
    displayName: "Google Chrome",
    role: { en: "Web Browser", tr: "Web Tarayıcısı" },
    plainSummary: {
      en: "Web browser connecting to websites, sync services, and web applications.",
      tr: "Web sitelerine ve bulut eşitleme servislerine bağlanan internet tarayıcısı.",
    },
    typicalBehavior: {
      en: "Normally uses HTTPS (443), QUIC (UDP 443), and mDNS (5353) for Chromecast.",
      tr: "Genellikle HTTPS (443), QUIC (UDP 443) ve Chromecast için mDNS (5353) kullanır.",
    },
  },
  "google-chrome": {
    displayName: "Google Chrome",
    role: { en: "Web Browser", tr: "Web Tarayıcısı" },
    plainSummary: {
      en: "Web browser connecting to websites, sync services, and web applications.",
      tr: "Web sitelerine ve bulut eşitleme servislerine bağlanan internet tarayıcısı.",
    },
    typicalBehavior: {
      en: "Normally uses HTTPS (443) and QUIC (UDP 443).",
      tr: "Genellikle HTTPS (443) ve QUIC (UDP 443) kullanır.",
    },
  },
  chromium: {
    displayName: "Chromium",
    role: { en: "Web Browser", tr: "Web Tarayıcısı" },
    plainSummary: {
      en: "Open-source web browser loading web pages over HTTPS/QUIC.",
      tr: "Web sayfalarını HTTPS/QUIC üzerinden açan açık kaynaklı tarayıcı.",
    },
    typicalBehavior: {
      en: "Normally uses HTTPS (443) and QUIC (UDP 443).",
      tr: "Normalde HTTPS (443) ve QUIC (UDP 443) kullanır.",
    },
  },
  brave: {
    displayName: "Brave Browser",
    role: { en: "Privacy Web Browser", tr: "Gizlilik Odaklı Tarayıcı" },
    plainSummary: {
      en: "Chromium-based browser with built-in ad & tracker blocking.",
      tr: "Yerleşik reklam ve izleyici engelleyicili Chromium tabanlı tarayıcı.",
    },
    typicalBehavior: {
      en: "Normally uses HTTPS (443) and QUIC (UDP 443).",
      tr: "Normalde HTTPS (443) ve QUIC (UDP 443) kullanır.",
    },
  },
  msedge: {
    displayName: "Microsoft Edge",
    role: { en: "Web Browser", tr: "Web Tarayıcısı" },
    plainSummary: {
      en: "Microsoft's desktop web browser.",
      tr: "Microsoft'un masaüstü internet tarayıcısı.",
    },
    typicalBehavior: {
      en: "Normally uses HTTPS (443) and QUIC (UDP 443).",
      tr: "Normalde HTTPS (443) ve QUIC (UDP 443) kullanır.",
    },
  },
  "systemd-resolved": {
    displayName: "systemd-resolved",
    role: { en: "Linux DNS Resolver", tr: "Linux DNS Çözümleyici" },
    plainSummary: {
      en: "Core Linux system service that translates domain names into IP addresses for all apps on your machine.",
      tr: "Bilgisayarınızdaki tüm uygulamalar adına alan adlarını IP adreslerine çeviren temel Linux sistem servisi.",
    },
    typicalBehavior: {
      en: "Normally uses DNS (53), DoT (853), and local mDNS (5353).",
      tr: "Normalde DNS (53), DoT (853) ve yerel mDNS (5353) kullanır.",
    },
  },
  "systemd-timesyncd": {
    displayName: "systemd-timesyncd",
    role: { en: "System Clock Sync", tr: "Sistem Saat Eşitleme" },
    plainSummary: {
      en: "Keeps your operating system clock accurate using NTP time servers.",
      tr: "İşletim sistemi saatini NTP sunucularıyla doğru tutar.",
    },
    typicalBehavior: {
      en: "Periodically sends small UDP packets to NTP (port 123).",
      tr: "Aralıklarla NTP (port 123) üzerinden küçük UDP paketleri gönderir.",
    },
  },
  networkmanager: {
    displayName: "NetworkManager",
    role: { en: "OS Network Controller", tr: "Sistem Ağ Yöneticisi" },
    plainSummary: {
      en: "Manages your Wi-Fi, Ethernet, DHCP address assignment, and VPN links.",
      tr: "Wi-Fi, kablolu ağ, IP adresi alma (DHCP) ve VPN bağlantılarını yönetir.",
    },
    typicalBehavior: {
      en: "Uses DHCP (67/68) and occasional connectivity checks over HTTPS/HTTP.",
      tr: "DHCP (67/68) ve zaman zaman internet varlığı kontrolü yapar.",
    },
  },
  "avahi-daemon": {
    displayName: "Avahi mDNS",
    role: { en: "Local Network Discovery", tr: "Yerel Ağ Keşfi" },
    plainSummary: {
      en: "Discovers local printers, shared folders, and .local devices on your Wi-Fi.",
      tr: "Yerel ağdaki yazıcıları, paylaşımları ve .local cihazları otomatik bulur.",
    },
    typicalBehavior: {
      en: "Listens and broadcasts on local UDP port 5353 (mDNS).",
      tr: "Yerel ağda UDP 5353 (mDNS) portu üzerinden çalışır.",
    },
  },
  cupsd: {
    displayName: "CUPS Print Server",
    role: { en: "Printing Service", tr: "Yazdırma Servisi" },
    plainSummary: {
      en: "Handles print jobs for USB and network printers.",
      tr: "USB ve ağ yazıcılarına gönderilen yazdırma işlerini yönetir.",
    },
    typicalBehavior: {
      en: "Listens on localhost port 631.",
      tr: "Yerel makinede (localhost) port 631'i dinler.",
    },
  },
  sshd: {
    displayName: "OpenSSH Server",
    role: { en: "Remote Login Server", tr: "Uzaktan Giriş Sunucusu" },
    plainSummary: {
      en: "Allows authorized remote computers to log into your machine securely via SSH.",
      tr: "Yetkili uzak cihazların SSH ile bilgisayarınıza şifreli bağlanmasını sağlar.",
    },
    typicalBehavior: {
      en: "Listens on TCP port 22. Disable or block if you do not log into this PC remotely.",
      tr: "TCP port 22'yi dinler. Bu bilgisayara uzaktan bağlanmıyorsanız kapatmanız güvenlidir.",
    },
  },
  ssh: {
    displayName: "OpenSSH Client",
    role: { en: "Remote Terminal Tool", tr: "Uzak Terminal Aracı" },
    plainSummary: {
      en: "Connects securely to remote Linux servers, Git hosts, or NAS devices.",
      tr: "Uzak sunuculara, Git depolarına veya NAS cihazlarına şifreli bağlantı kurar.",
    },
    typicalBehavior: {
      en: "Connects outbound over encrypted TCP port 22.",
      tr: "Şifreli TCP port 22 üzerinden giden bağlantı açar.",
    },
  },
  code: {
    displayName: "Visual Studio Code",
    role: { en: "Code Editor / IDE", tr: "Kod Editörü / IDE" },
    plainSummary: {
      en: "Developer editor checking extensions, Git repos, language servers, and updates.",
      tr: "Eklentileri, Git depolarını ve güncellemeleri kontrol eden yazılım geliştirme editörü.",
    },
    typicalBehavior: {
      en: "Uses encrypted HTTPS (443) and occasionally local dev ports.",
      tr: "Şifreli HTTPS (443) ve yerel geliştirme portlarını kullanır.",
    },
  },
  discord: {
    displayName: "Discord",
    role: { en: "Voice & Chat App", tr: "Sesli ve Yazılı Sohbet" },
    plainSummary: {
      en: "Messaging, voice channels, and screen sharing application.",
      tr: "Mesajlaşma, sesli sohbet ve ekran paylaşımı uygulaması.",
    },
    typicalBehavior: {
      en: "Uses HTTPS (443) for chat/media and high UDP ports during voice calls.",
      tr: "Sohbet için HTTPS (443), sesli görüşmelerde yüksek UDP portlarını kullanır.",
    },
  },
  slack: {
    displayName: "Slack",
    role: { en: "Team Messaging", tr: "Ekip Mesajlaşması" },
    plainSummary: {
      en: "Workplace chat, huddles, and file sharing app.",
      tr: "İş yeri mesajlaşma, sesli görüşme ve dosya paylaşımı uygulaması.",
    },
    typicalBehavior: {
      en: "Maintains persistent encrypted HTTPS/WebSocket (443) connections.",
      tr: "Kalıcı şifreli HTTPS/WebSocket (443) bağlantıları kullanır.",
    },
  },
  telegram: {
    displayName: "Telegram Desktop",
    role: { en: "Messaging App", tr: "Mesajlaşma Uygulaması" },
    plainSummary: {
      en: "Instant messaging and encrypted media sync client.",
      tr: "Anlık mesajlaşma ve medya eşitleme uygulaması.",
    },
    typicalBehavior: {
      en: "Connects to Telegram datacenters over port 443.",
      tr: "Port 443 üzerinden Telegram veri merkezlerine bağlanır.",
    },
  },
  "telegram-desktop": {
    displayName: "Telegram Desktop",
    role: { en: "Messaging App", tr: "Mesajlaşma Uygulaması" },
    plainSummary: {
      en: "Instant messaging and encrypted media sync client.",
      tr: "Anlık mesajlaşma ve medya eşitleme uygulaması.",
    },
    typicalBehavior: {
      en: "Connects to Telegram datacenters over port 443.",
      tr: "Port 443 üzerinden Telegram veri merkezlerine bağlanır.",
    },
  },
  "systemd-networkd": {
    displayName: "systemd-networkd",
    role: { en: "Linux Network Manager", tr: "Linux Ağ Yapılandırıcısı" },
    plainSummary: {
      en: "Core Linux daemon managing network links, IP addresses, and routing.",
      tr: "Ağ arayüzlerini, IP adreslerini ve yönlendirmeyi yöneten temel Linux servisi.",
    },
    typicalBehavior: {
      en: "Uses DHCP (67/68) and local link discovery.",
      tr: "DHCP (67/68) ve yerel ağ bağlantısı yönetimi yapar.",
    },
  },
  wpa_supplicant: {
    displayName: "wpa_supplicant",
    role: { en: "Wi-Fi Authentication", tr: "Wi-Fi Kimlik Doğrulama" },
    plainSummary: {
      en: "Handles WPA2/WPA3 wireless encryption and Wi-Fi login handshakes.",
      tr: "WPA2/WPA3 kablosuz şifreleme ve Wi-Fi oturum açma işlemlerini yürütür.",
    },
    typicalBehavior: {
      en: "Communicates only with your Wi-Fi access point at link layer.",
      tr: "Yalnızca kablosuz erişim noktası ile iletişim kurar.",
    },
  },
  dhclient: {
    displayName: "DHCP Client",
    role: { en: "IP Address Lease", tr: "IP Adresi Kiralama" },
    plainSummary: {
      en: "Requests your local IP address, gateway, and DNS settings from your router.",
      tr: "Modeminizden yerel IP adresi, ağ geçidi ve DNS bilgilerini alır.",
    },
    typicalBehavior: {
      en: "Uses UDP ports 67/68 on your local network.",
      tr: "Yerel ağda UDP 67/68 portlarını kullanır.",
    },
  },
  cargo: {
    displayName: "Cargo (Rust)",
    role: { en: "Package Manager", tr: "Rust Paket Yöneticisi" },
    plainSummary: {
      en: "Downloads Rust crates and builds software projects.",
      tr: "Rust kütüphanelerini indirir ve projeleri derler.",
    },
    typicalBehavior: {
      en: "Connects to crates.io and GitHub over HTTPS (443).",
      tr: "crates.io ve GitHub'a HTTPS (443) üzerinden bağlanır.",
    },
  },
  lsass: {
    displayName: "Windows LSASS",
    role: { en: "Windows Security Auth", tr: "Windows Güvenlik Yetkilendirme" },
    plainSummary: {
      en: "Core Windows authentication service handling logins and security tokens.",
      tr: "Windows oturum açma ve güvenlik belirteçlerini yöneten temel sistem servisi.",
    },
    typicalBehavior: {
      en: "Normally stays local; only contacts domain controllers on corporate networks.",
      tr: "Normalde yerel çalışır; yalnızca kurumsal ağlarda alan denetleyicisine bağlanır.",
    },
  },
  explorer: {
    displayName: "Windows Explorer",
    role: { en: "Desktop Shell", tr: "Masaüstü Kabuğu" },
    plainSummary: {
      en: "Windows desktop, taskbar, and file manager.",
      tr: "Windows masaüstü, görev çubuğu ve dosya yöneticisi.",
    },
    typicalBehavior: {
      en: "Occasional LAN file share (SMB) or Microsoft HTTPS lookups.",
      tr: "Zaman zaman yerel dosya paylaşımı (SMB) veya Microsoft HTTPS bağlantıları açar.",
    },
  },
  system: {
    displayName: "OS Kernel / System",
    role: { en: "Operating System Kernel", tr: "İşletim Sistemi Çekirdeği" },
    plainSummary: {
      en: "Low-level operating system networking tasks such as SMB, mDNS, or kernel tunnels.",
      tr: "SMB, mDNS veya çekirdek tünelleri gibi düşük seviye işletim sistemi ağ görevleri.",
    },
    typicalBehavior: {
      en: "Check listening ports if exposed to 0.0.0.0 on public Wi-Fi.",
      tr: "Ortak Wi-Fi'da 0.0.0.0 üzerinde açık port varsa kontrol edin.",
    },
  },
  "signal-desktop": {
    displayName: "Signal Desktop",
    role: { en: "Encrypted Messenger", tr: "Şifreli Mesajlaşma" },
    plainSummary: {
      en: "End-to-end encrypted messaging and calling application.",
      tr: "Uçtan uca şifreli mesajlaşma ve arama uygulaması.",
    },
    typicalBehavior: {
      en: "Communicates via encrypted HTTPS (443).",
      tr: "Şifreli HTTPS (443) üzerinden iletişim kurar.",
    },
  },
  thunderbird: {
    displayName: "Mozilla Thunderbird",
    role: { en: "Email Client", tr: "E-Posta İstemcisi" },
    plainSummary: {
      en: "Desktop email, calendar, and contacts client.",
      tr: "Masaüstü e-posta, takvim ve kişi yönetimi uygulaması.",
    },
    typicalBehavior: {
      en: "Uses IMAPS (993), SMTPS (465/587), and HTTPS (443).",
      tr: "IMAPS (993), SMTPS (465/587) ve HTTPS (443) kullanır.",
    },
  },
  spotify: {
    displayName: "Spotify",
    role: { en: "Music Streaming", tr: "Müzik Akışı" },
    plainSummary: {
      en: "Streams audio, podcasts, and album artwork.",
      tr: "Müzik, podcast ve albüm kapaklarını internetten aktarır.",
    },
    typicalBehavior: {
      en: "Uses HTTPS (443), port 4070, and local mDNS (5353) for Spotify Connect.",
      tr: "HTTPS (443), port 4070 ve Spotify Connect için yerel mDNS (5353) kullanır.",
    },
  },
  steam: {
    displayName: "Steam",
    role: { en: "Gaming Platform", tr: "Oyun Platformu" },
    plainSummary: {
      en: "Downloads games, syncs cloud saves, and connects friends chat.",
      tr: "Oyunları indirir, bulut kayıtlarını eşitler ve arkadaş sohbetini yönetir.",
    },
    typicalBehavior: {
      en: "Uses HTTPS (443) and Steam UDP ports (27000–27050).",
      tr: "HTTPS (443) ve Steam UDP portlarını (27000–27050) kullanır.",
    },
  },
  curl: {
    displayName: "cURL",
    role: { en: "Command-Line Downloader", tr: "Komut Satırı İndirme Aracı" },
    plainSummary: {
      en: "Terminal utility used by scripts or developers to fetch URLs or call APIs.",
      tr: "Betiklerin veya geliştiricilerin URL indirmek veya API çağırmak için kullandığı terminal aracı.",
    },
    typicalBehavior: {
      en: "Normal when you run a script; suspicious if triggered unexpectedly over plain HTTP or unknown IPs.",
      tr: "Siz çalıştırdığınızda normaldir; habersiz veya şifresiz HTTP üzerinden çalışıyorsa dikkat edilmelidir.",
    },
  },
  wget: {
    displayName: "GNU Wget",
    role: { en: "Command-Line Downloader", tr: "Komut Satırı İndirme Aracı" },
    plainSummary: {
      en: "Terminal tool for downloading files from the web.",
      tr: "İnternetten dosya indirmek için kullanılan komut satırı aracı.",
    },
    typicalBehavior: {
      en: "Uses HTTPS (443) or HTTP (80) when invoked manually or by scripts.",
      tr: "Kullanıcı veya betikler çağırdığında HTTPS (443) ya da HTTP (80) kullanır.",
    },
  },
  git: {
    displayName: "Git",
    role: { en: "Version Control", tr: "Sürüm Kontrol Sistemi" },
    plainSummary: {
      en: "Syncs source code repositories with GitHub, GitLab, or private remotes.",
      tr: "Kaynak kod depolarını GitHub, GitLab veya özel sunucularla eşitler.",
    },
    typicalBehavior: {
      en: "Connects over encrypted HTTPS (443) or SSH (22).",
      tr: "Şifreli HTTPS (443) veya SSH (22) üzerinden bağlanır.",
    },
  },
  node: {
    displayName: "Node.js",
    role: { en: "JavaScript Runtime", tr: "JavaScript Çalışma Ortamı" },
    plainSummary: {
      en: "Runs developer tools, local web servers, or Electron apps.",
      tr: "Geliştirici araçlarını, yerel web sunucularını veya Electron uygulamalarını çalıştırır.",
    },
    typicalBehavior: {
      en: "Uses HTTPS (443) for packages/APIs or local dev ports (3000/5173/8080).",
      tr: "Paket/API çağrıları için HTTPS (443) veya yerel geliştirme portlarını kullanır.",
    },
  },
  python: {
    displayName: "Python",
    role: { en: "Scripting Runtime", tr: "Python Çalışma Ortamı" },
    plainSummary: {
      en: "Runs Python scripts, AI/data tools, or desktop utilities.",
      tr: "Python betiklerini, veri araçlarını veya masaüstü uygulamalarını çalıştırır.",
    },
    typicalBehavior: {
      en: "Depends on the script you run; verify unexpected outbound connections.",
      tr: "Çalıştırdığınız betiğe bağlıdır; beklemediğiniz dış bağlantıları kontrol edin.",
    },
  },
  python3: {
    displayName: "Python 3",
    role: { en: "Scripting Runtime", tr: "Python 3 Çalışma Ortamı" },
    plainSummary: {
      en: "Runs Python 3 scripts, automation tools, or local apps.",
      tr: "Python 3 betiklerini, otomasyon araçlarını veya yerel uygulamaları çalıştırır.",
    },
    typicalBehavior: {
      en: "Depends on the script you run; verify unexpected outbound connections.",
      tr: "Çalıştırdığınız betiğe bağlıdır; beklemediğiniz dış bağlantıları kontrol edin.",
    },
  },
  postgres: {
    displayName: "PostgreSQL",
    role: { en: "Database Server", tr: "Veritabanı Sunucusu" },
    plainSummary: {
      en: "Local relational database engine storing application data.",
      tr: "Uygulama verilerini depolayan yerel veritabanı motoru.",
    },
    typicalBehavior: {
      en: "Should only listen locally on 127.0.0.1:5432.",
      tr: "Yalnızca yerel 127.0.0.1:5432 üzerinde dinlemelidir.",
    },
  },
  dockerd: {
    displayName: "Docker Engine",
    role: { en: "Container Runtime", tr: "Konteyner Motoru" },
    plainSummary: {
      en: "Pulls container images and manages virtual container networks.",
      tr: "Konteyner imajlarını indirir ve sanal konteyner ağlarını yönetir.",
    },
    typicalBehavior: {
      en: "Uses HTTPS (443) to pull images and creates local bridge adapters (docker0).",
      tr: "İmaj indirmek için HTTPS (443) kullanır ve yerel sanal ağlar (docker0) oluşturur.",
    },
  },
  tor: {
    displayName: "Tor Daemon",
    role: { en: "Anonymity Router", tr: "Anonimlik Yönlendiricisi" },
    plainSummary: {
      en: "Routes traffic through encrypted Tor onion relays to hide your IP.",
      tr: "IP adresinizi gizlemek için trafiği şifreli Tor düğümleri üzerinden yönlendirir.",
    },
    typicalBehavior: {
      en: "Listens locally on 127.0.0.1:9050 and connects outbound to Tor relays.",
      tr: "Yerelde 127.0.0.1:9050'yi dinler ve Tor rölelerine dış bağlantı açar.",
    },
  },
  tailscaled: {
    displayName: "Tailscale",
    role: { en: "Mesh VPN", tr: "Örgü VPN Servisi" },
    plainSummary: {
      en: "Encrypted WireGuard-based private network linking your own devices.",
      tr: "Kendi cihazlarınızı birbirine bağlayan WireGuard tabanlı şifreli özel ağ.",
    },
    typicalBehavior: {
      en: "Uses UDP (41641) and HTTPS (443) coordination.",
      tr: "UDP (41641) ve HTTPS (443) koordinasyonu kullanır.",
    },
  },
  syncthing: {
    displayName: "Syncthing",
    role: { en: "P2P File Sync", tr: "Cihazlar Arası Dosya Eşitleme" },
    plainSummary: {
      en: "Synchronizes folders directly between your own devices with encryption.",
      tr: "Klasörlerinizi kendi cihazlarınız arasında şifreli olarak doğrudan eşitler.",
    },
    typicalBehavior: {
      en: "Uses port 22000 (TCP/UDP) and local discovery.",
      tr: "Port 22000 (TCP/UDP) ve yerel cihaz keşfini kullanır.",
    },
  },
  svchost: {
    displayName: "Windows Service Host",
    role: { en: "Windows OS Services", tr: "Windows Sistem Servisleri" },
    plainSummary: {
      en: "Built-in Windows host process running core OS services like DNS, time sync, and Windows Update.",
      tr: "DNS, saat eşitleme ve Windows Update gibi temel Windows servislerini barındıran sistem süreci.",
    },
    typicalBehavior: {
      en: "Normally connects to DNS (53), NTP (123), and Microsoft HTTPS (443) endpoints.",
      tr: "Normalde DNS (53), NTP (123) ve Microsoft HTTPS (443) adreslerine bağlanır.",
    },
  },
  neteye: {
    displayName: "NetEye",
    role: { en: "Network Security Monitor", tr: "Ağ Güvenlik İzleyici" },
    plainSummary: {
      en: "NetEye itself — stays offline-first unless you trigger an opt-in diagnostic check.",
      tr: "NetEye uygulaması — siz isteğe bağlı teşhis başlatmadıkça çevrimdışı kalır.",
    },
    typicalBehavior: {
      en: "Local IPC only during normal monitoring.",
      tr: "Normal izleme sırasında dış ağ bağlantısı açmaz.",
    },
  },
};

export function explainKnownApp(
  processName: string | null | undefined,
  lang: ExplainerLang,
): {
  recognized: boolean;
  displayName: string;
  role: string;
  plainSummary: string;
  typicalBehavior: string;
} {
  const raw = (processName ?? "").trim();
  const normalized = raw.toLowerCase().replace(/\.exe$/, "");

  const match = KNOWN_APPS[normalized];
  if (match) {
    return {
      recognized: true,
      displayName: match.displayName,
      role: match.role[lang],
      plainSummary: match.plainSummary[lang],
      typicalBehavior: match.typicalBehavior[lang],
    };
  }

  return {
    recognized: false,
    displayName: raw || (lang === "tr" ? "Bilinmeyen Uygulama" : "Unknown Application"),
    role: lang === "tr" ? "Tanınmayan Süreç" : "Unrecognized Process",
    plainSummary:
      lang === "tr"
        ? "Bu uygulama NetEye'ın yerleşik bilinen program listesinde yer almıyor. Çalıştırdığınız özel bir yazılım veya kontrol etmeniz gereken bilinmeyen bir süreç olabilir."
        : "This app is not in NetEye's built-in recognized catalog. It may be a niche tool you installed, or an unknown background process worth verifying.",
    typicalBehavior:
      lang === "tr"
        ? "Dosya yolunu (/tmp gibi geçici klasörlerden çalışıp çalışmadığını) ve bağlandığı hedefi kontrol edin; tanımıyorsanız internetini kesin."
        : "Check its executable path (especially temporary folders like /tmp) and destination; cut its internet access if you did not start it.",
  };
}

export function explainServiceByKey(
  serviceKey: string,
  port: number,
  lang: ExplainerLang,
): { plainSummary: string; safetyNote: string } {
  const key = serviceKey.trim().toLowerCase();
  const byKey: Record<string, { plainSummary: LocalizedText; safetyNote: LocalizedText }> = {
    https: {
      plainSummary: {
        en: "HTTPS encrypts communication with websites, cloud services, and APIs so passwords and pages stay private.",
        tr: "HTTPS, internet siteleri ve bulut servisleriyle şifreli iletişim kurar. Tarayıcıların ve modern uygulamaların kullanması tamamen normaldir.",
      },
      safetyNote: {
        en: "Safe for browsers and known apps. Inspect unrecognized background binaries even over HTTPS.",
        tr: "Tarayıcılar ve bilinen uygulamalar için güvenlidir. Tanımadığınız arka plan uygulamalarını yine de kontrol edin.",
      },
    },
    quic: {
      plainSummary: {
        en: "QUIC (HTTP/3 over UDP 443) is the faster encrypted web protocol used by modern browsers like Firefox and Chrome.",
        tr: "QUIC (UDP 443 üzerinden HTTP/3), Firefox ve Chrome gibi modern tarayıcıların web sitelerini daha hızlı ve şifreli açmak için kullandığı protokoldür.",
      },
      safetyNote: {
        en: "Encrypted and normal for web browsers.",
        tr: "Şifrelidir ve web tarayıcıları için tamamen normaldir.",
      },
    },
    https_alt: {
      plainSummary: {
        en: "Alternate encrypted HTTPS port (such as 8443) commonly used by dashboards, dev proxies, or cloud APIs.",
        tr: "Genellikle yönetim panelleri, geliştirme araçları veya bulut API'leri tarafından kullanılan alternatif şifreli HTTPS portu (örn. 8443).",
      },
      safetyNote: {
        en: "Usually encrypted; verify the app using it is one you recognize.",
        tr: "Genellikle şifrelidir; kullanan uygulamayı tanıdığınızdan emin olun.",
      },
    },
    http: {
      plainSummary: {
        en: "Unencrypted web traffic (HTTP). Data sent here can be read or altered on shared Wi-Fi networks.",
        tr: "Şifresiz web trafiği (HTTP). Buradan gönderilen veriler ortak Wi-Fi ağlarında başkaları tarafından okunabilir veya değiştirilebilir.",
      },
      safetyNote: {
        en: "Yellow caution: avoid entering credentials or trusting downloads over plain HTTP.",
        tr: "Sarı uyarı: şifresiz HTTP üzerinden hassas bilgi göndermeyin; gereksizse uygulamayı sınırlayın.",
      },
    },
    dns: {
      plainSummary: {
        en: "DNS translates website names (github.com) into IP addresses. Plain port 53 lookups are visible to your Wi-Fi router and ISP.",
        tr: "DNS, site isimlerini IP adreslerine çevirir. Standart port 53 sorguları modeminiz ve internet sağlayıcınız tarafından görülebilir.",
      },
      safetyNote: {
        en: "Normal for your OS resolver (systemd-resolved). Turn on Encrypted DNS (DoH/DoT) in Privacy & Tunnel for better privacy.",
        tr: "Sistem DNS servisi için normaldir. Daha fazla gizlilik için Gizlilik & Tünel'den Şifreli DNS (DoH/DoT) açabilirsiniz.",
      },
    },
    dot: {
      plainSummary: {
        en: "DNS over TLS (port 853) encrypts every website address lookup so local networks cannot track domains you visit.",
        tr: "TLS üzerinden DNS (port 853), ziyaret ettiğiniz sitelerin sorgularını şifreleyerek yerel ağda izlenmenizi engeller.",
      },
      safetyNote: {
        en: "Privacy-enhancing encrypted DNS service.",
        tr: "Gizliliği güçlendiren şifreli DNS servisidir.",
      },
    },
    mdns: {
      plainSummary: {
        en: "Multicast DNS (port 5353) discovers printers, smart speakers, Chromecast, and .local devices inside your Wi-Fi.",
        tr: "mDNS (port 5353), aynı Wi-Fi ağındaki yazıcıları, akıllı TV'leri ve .local cihazları otomatik bulur.",
      },
      safetyNote: {
        en: "Normal on home/office networks; does not leave your local LAN.",
        tr: "Ev ve ofis ağlarında normaldir; yerel ağ dışına çıkmaz.",
      },
    },
    ntp: {
      plainSummary: {
        en: "Network Time Protocol (port 123) keeps your computer clock synchronized with official time servers.",
        tr: "Ağ Zaman Protokolü (port 123), bilgisayarınızın saatini zaman sunucularıyla otomatik eşitler.",
      },
      safetyNote: {
        en: "Routine OS maintenance — safe.",
        tr: "Standart işletim sistemi bakımıdır — güvenlidir.",
      },
    },
    ssh: {
      plainSummary: {
        en: "Secure Shell (port 22) provides encrypted remote terminal login and secure file transfer.",
        tr: "SSH (port 22), uzak sunuculara şifreli terminal erişimi ve güvenli dosya aktarımı sağlar.",
      },
      safetyNote: {
        en: "Safe when connecting outbound to your servers. Block port 22 if you don't want others trying to log into your PC.",
        tr: "Kendi sunucunuza bağlanırken güvenlidir. Bilgisayarınıza dışarıdan giriş yapılmasını istemiyorsanız port 22'yi engelleyin.",
      },
    },
    rdp: {
      plainSummary: {
        en: "Remote Desktop Protocol (port 3389) shares full desktop screen control over the network.",
        tr: "Uzak Masaüstü (port 3389), bilgisayarınızın ekran kontrolünü ağ üzerinden paylaşır.",
      },
      safetyNote: {
        en: "High-value target for attackers — never expose publicly without a VPN.",
        tr: "Saldırganların sık hedef aldığı bir servistir — VPN olmadan dışa açık bırakmayın.",
      },
    },
    vnc: {
      plainSummary: {
        en: "VNC (port 5900) streams desktop screen control; often weakly encrypted unless tunneled over SSH/VPN.",
        tr: "VNC (port 5900) ekran paylaşımı sağlar; SSH/VPN olmadan zayıf şifreleme kullanabilir.",
      },
      safetyNote: {
        en: "Keep restricted to localhost or VPN only.",
        tr: "Yalnızca yerel makine veya VPN ile sınırlı tutun.",
      },
    },
    vpn_tunnel: {
      plainSummary: {
        en: "Encrypted VPN tunnel (such as WireGuard or OpenVPN) shielding your IP and traffic.",
        tr: "IP adresinizi ve trafiğinizi koruyan şifreli VPN tüneli (WireGuard, OpenVPN vb.).",
      },
      safetyNote: {
        en: "Safe when using your own trusted VPN profile.",
        tr: "Kendi güvendiğiniz VPN profilini kullanırken güvenlidir.",
      },
    },
    tor: {
      plainSummary: {
        en: "Tor anonymity network routing traffic through multi-hop encrypted relays.",
        tr: "Trafiği çok katmanlı şifreli düğümlerden geçiren Tor anonimlik ağı.",
      },
      safetyNote: {
        en: "Expected when Tor Mode is enabled. Verify if you did not turn Tor on.",
        tr: "Tor Modu açıkken normaldir. Tor'u siz açmadıysanız hangi uygulamanın kullandığını kontrol edin.",
      },
    },
    database: {
      plainSummary: {
        en: "Local or remote database server (PostgreSQL, MySQL, Redis, MongoDB).",
        tr: "Yerel veya uzak veritabanı sunucusu (PostgreSQL, MySQL, Redis, MongoDB).",
      },
      safetyNote: {
        en: "Safe on 127.0.0.1 (localhost). Block immediately if unintentionally exposed to 0.0.0.0.",
        tr: "127.0.0.1 üzerinde güvenlidir. Yanlışlıkla 0.0.0.0 ile ağa açıksa hemen engelleyin.",
      },
    },
    mail: {
      plainSummary: {
        en: "Email delivery and mailbox sync service (IMAPS, SMTPS, SMTP, POP3).",
        tr: "E-posta gönderim ve posta kutusu eşitleme servisi (IMAPS, SMTPS, SMTP, POP3).",
      },
      safetyNote: {
        en: "Normal for email apps over encrypted ports (465, 587, 993). Plain port 25 can indicate spam malware.",
        tr: "Şifreli portlarda (465, 587, 993) normaldir. Şifresiz port 25 spam zararlısına işaret edebilir.",
      },
    },
    cups: {
      plainSummary: {
        en: "CUPS local printing service (port 631) managing printers on your computer.",
        tr: "Bilgisayarınızdaki yazıcıları yöneten CUPS yerel yazdırma servisi (port 631).",
      },
      safetyNote: {
        en: "Safe when limited to localhost (127.0.0.1 / ::1).",
        tr: "Yalnızca yerel makineye (127.0.0.1 / ::1) kapalıyken güvenlidir.",
      },
    },
    smb: {
      plainSummary: {
        en: "SMB / Samba shared folders and network drives (port 445/139).",
        tr: "SMB / Samba yerel ağ dosya ve klasör paylaşımı (port 445/139).",
      },
      safetyNote: {
        en: "Only safe on trusted private LANs — block on public Wi-Fi.",
        tr: "Yalnızca güvendiğiniz özel ev/ofis ağlarında kullanın; ortak Wi-Fi'da engelleyin.",
      },
    },
    ftp: {
      plainSummary: {
        en: "Legacy unencrypted file transfer protocol (port 21) transmitting credentials in cleartext.",
        tr: "Parolaları şifresiz aktaran eski dosya aktarım protokolü (port 21).",
      },
      safetyNote: {
        en: "Insecure — prefer encrypted SFTP (port 22).",
        tr: "Güvensizdir — şifreli SFTP (port 22) tercih edin.",
      },
    },
    suspicious_service: {
      plainSummary: {
        en: "High-risk port commonly associated with backdoors, reverse shells, or malware command-and-control beacons.",
        tr: "Arka kapılar, ters kabuklar (reverse shell) veya zararlı komuta-kontrol bağlantılarıyla sık ilişkilendirilen yüksek riskli port.",
      },
      safetyNote: {
        en: "Danger! Unless you intentionally launched a local security lab tool, cut the app and block this port now.",
        tr: "Tehlikeli! Bilinçli bir güvenlik testi yapmıyorsanız uygulamayı ve portu hemen engelleyin.",
      },
    },
    custom: {
      plainSummary: {
        en: `Application-specific or non-standard network service running on port ${port}.`,
        tr: `Port ${port} üzerinde çalışan uygulamaya özel veya standart dışı ağ servisi.`,
      },
      safetyNote: {
        en: "Check which application owns this connection and block it if unrecognized.",
        tr: "Bu portu kullanan uygulamayı inceleyin; tanımıyorsanız tek tıkla engelleyebilirsiniz.",
      },
    },
  };

  if (byKey[key]) {
    return {
      plainSummary: byKey[key].plainSummary[lang],
      safetyNote: byKey[key].safetyNote[lang],
    };
  }

  const fallback = explainPortService(port, undefined, lang);
  return {
    plainSummary: fallback.plainSummary,
    safetyNote: fallback.safetyNote,
  };
}

export function explainConnectionInPlainLanguage(
  conn: LiveConnection,
  lang: ExplainerLang,
): string {
  const app = explainKnownApp(conn.processName, lang);
  const servicePort =
    conn.direction === "inbound" ? conn.localPort : conn.remotePort;
  const service = explainPortService(servicePort, conn.protocol, lang);
  const stateInfo = explainTcpState(conn.state, lang);
  const target = conn.remoteHost
    ? `${conn.remoteHost} (${conn.remoteAddress})`
    : conn.remoteAddress;
  const pidPart = conn.pid !== null ? ` (PID ${conn.pid})` : "";

  if (lang === "tr") {
    const directionSentence =
      conn.direction === "inbound"
        ? `${target} adresinden bilgisayarınızdaki ${app.displayName}${pidPart} uygulamasına ${service.name} (port ${servicePort}) üzerinden gelen bağlantı var.`
        : `${app.displayName}${pidPart}, ${target} adresine ${conn.isEncryptedPort ? "şifreli" : "şifresiz"} ${service.name} (port ${servicePort}) üzerinden bağlanıyor.`;

    const riskSentence =
      conn.riskLevel === "danger"
        ? "Bu bağlantı yüksek risk sinyalleri içeriyor — siz başlatmadıysanız uygulamayı veya IP'yi hemen engellemeniz önerilir."
        : conn.riskLevel === "suspicious"
          ? "Şüpheli bir sinyal (şifresiz trafik, gelen erişim veya tanınmayan hedef gibi) mevcut; incelemeniz faydalı olur."
          : "Şifreli ve beklenen davranışa uyduğu için şu an güvenli görünüyor.";

    return `${directionSentence} Durum: ${stateInfo.label} (${conn.state}). ${riskSentence}`;
  }

  const directionSentence =
    conn.direction === "inbound"
      ? `${target} is connecting inbound to ${app.displayName}${pidPart} on your machine via ${service.name} (port ${servicePort}).`
      : `${app.displayName}${pidPart} is sending ${conn.isEncryptedPort ? "encrypted" : "unencrypted"} ${service.name} (port ${servicePort}) traffic to ${target}.`;

  const riskSentence =
    conn.riskLevel === "danger"
      ? "High-risk signals were triggered — if you did not start this, cut the app or block the IP immediately."
      : conn.riskLevel === "suspicious"
        ? "Worth a quick check due to cleartext transport, inbound access, or an unfamiliar destination."
        : "Looks safe and consistent with normal encrypted traffic.";

  return `${directionSentence} Status: ${stateInfo.label} (${conn.state}). ${riskSentence}`;
}

export const GLOSSARY_ENTRIES: GlossaryEntry[] = [
  // Basics
  {
    id: "ip-address",
    category: "basics",
    shortTag: "IP",
    term: { en: "IP Address", tr: "IP Adresi" },
    summary: {
      en: "A numeric street address for every device on a network. Local IPs (like 192.168.1.42) only work inside your Wi-Fi; Public IPs identify your router on the internet.",
      tr: "Ağdaki her cihazın sayısal ev adresidir. Yerel IP'ler (192.168.1.42 gibi) yalnızca ev/ofis ağınızda geçerlidir; Genel (Dış) IP ise modeminizin internette görünen adresidir.",
    },
    example: {
      en: "Local: 192.168.1.42 · Public: 203.0.113.42",
      tr: "Yerel: 192.168.1.42 · Dış IP: 203.0.113.42",
    },
  },
  {
    id: "gateway",
    category: "basics",
    shortTag: "ROUTER",
    term: { en: "Default Gateway", tr: "Varsayılan Ağ Geçidi (Gateway)" },
    summary: {
      en: "Your router's address on the local network. All internet traffic leaves your computer through the gateway.",
      tr: "Modeminizin veya router'ınızın yerel ağdaki adresidir. İnternete giden tüm veriler önce bu kapıdan geçer.",
    },
  },
  {
    id: "dns",
    category: "basics",
    shortTag: "DNS",
    term: { en: "DNS (Domain Name System)", tr: "DNS (Alan Adı Sistemi)" },
    summary: {
      en: "The internet's phonebook that turns readable names (github.com) into IP numbers. Standard DNS is unencrypted; DoH/DoT encrypts it so nobody on Wi-Fi can spy on sites you visit.",
      tr: "Site isimlerini (github.com) IP numaralarına çeviren rehberdir. Standart DNS şifresizdir; DoH/DoT ise sorgularınızı şifreleyerek ziyaret ettiğiniz siteleri gizler.",
    },
    actionTip: {
      en: "Enable Encrypted DNS in Privacy & Tunnel.",
      tr: "Gizlilik & Tünel bölümünden Şifreli DNS'i etkinleştirin.",
    },
  },
  {
    id: "port",
    category: "basics",
    shortTag: "PORT",
    term: { en: "Port Number", tr: "Port Numarası" },
    summary: {
      en: "Think of an IP address as a building and ports (1–65535) as numbered apartment doors. Port 443 is encrypted web (HTTPS), 53 is DNS, and 22 is SSH remote login.",
      tr: "IP adresini bir apartman, portları (1–65535) ise daire kapıları gibi düşünün. Port 443 şifreli web (HTTPS), 53 DNS, 22 ise SSH uzaktan giriş kapısıdır.",
    },
  },
  {
    id: "bind-scope",
    category: "basics",
    shortTag: "0.0.0.0 / 127.0.0.1",
    term: {
      en: "Local-only (127.0.0.1) vs Exposed (0.0.0.0)",
      tr: "Yalnızca Yerel (127.0.0.1) ve Ağa Açık (0.0.0.0)",
    },
    summary: {
      en: "127.0.0.1 (localhost) locks a service inside your computer so outsiders cannot touch it. 0.0.0.0 opens the door to all devices on your Wi-Fi or network.",
      tr: "127.0.0.1 (localhost) servisi sadece kendi bilgisayarınıza kilitler; dışarıdan erişilemez. 0.0.0.0 ise aynı Wi-Fi veya ağdaki tüm cihazlara kapıyı açar.",
    },
  },
  {
    id: "mac-arp",
    category: "basics",
    shortTag: "MAC / ARP",
    term: { en: "MAC Address & ARP", tr: "MAC Adresi ve ARP" },
    summary: {
      en: "Every Wi-Fi or Ethernet chip has a hardware serial ID (MAC). ARP matches local IPs to MACs. Duplicate MACs on two IPs can mean an ARP spoofing attack.",
      tr: "Her ağ kartının donanımsal seri kimliği (MAC) vardır. ARP yerel IP'leri bu kimliklerle eşleştirir. İki IP'nin aynı MAC'i paylaşması ARP sahteciliği (dinleme) saldırısına işaret edebilir.",
    },
  },
  {
    id: "sha256",
    category: "basics",
    shortTag: "SHA-256",
    term: { en: "SHA-256 Fingerprint", tr: "SHA-256 Dosya Parmak İzi" },
    summary: {
      en: "A unique digital seal generated from an app's binary file. Even a 1-byte tamper completely changes the hash, letting NetEye catch modified programs.",
      tr: "Bir uygulamanın kurulum dosyasından üretilen benzersiz dijital mühürdür. Dosyada tek bir bayt bile değişse hash tamamen değişir; böylece NetEye müdahale edilmiş programları yakalar.",
    },
  },

  // Connection States
  {
    id: "state-established",
    category: "states",
    shortTag: "ESTABLISHED",
    term: { en: "ESTABLISHED", tr: "ESTABLISHED (Aktif)" },
    summary: {
      en: "The app and remote server are actively connected and exchanging data right now.",
      tr: "Uygulama ile uzak sunucu şu anda aktif olarak bağlı ve veri alışverişi yapıyor.",
    },
  },
  {
    id: "state-listen",
    category: "states",
    shortTag: "LISTEN",
    term: { en: "LISTEN", tr: "LISTEN (Dinliyor)" },
    summary: {
      en: "A program opened a port on your computer and is waiting for incoming connections.",
      tr: "Bir program bilgisayarınızda bir port açmış ve gelen bağlantıları bekliyor.",
    },
  },
  {
    id: "state-syn-sent",
    category: "states",
    shortTag: "SYN_SENT",
    term: { en: "SYN_SENT", tr: "SYN_SENT (Bağlanıyor)" },
    summary: {
      en: "An app just knocked on a remote server's door and is waiting for a reply.",
      tr: "Bir uygulama uzak sunucuya bağlantı isteği gönderdi ve yanıt bekliyor.",
    },
  },
  {
    id: "state-time-wait",
    category: "states",
    shortTag: "TIME_WAIT",
    term: { en: "TIME_WAIT / CLOSE_WAIT", tr: "TIME_WAIT / CLOSE_WAIT (Kapanıyor)" },
    summary: {
      en: "The transfer finished and the operating system is cleaning up the closed connection. Completely normal.",
      tr: "Veri aktarımı bitti ve işletim sistemi kapanan bağlantıyı temizliyor. Tamamen normaldir.",
    },
  },

  // Risk Colors
  {
    id: "risk-safe",
    category: "risks",
    shortTag: "SAFE",
    term: { en: "Green — Safe", tr: "Yeşil — Güvenli" },
    summary: {
      en: "Encrypted connection, recognized service, or localhost-only port with no threat signals.",
      tr: "Şifreli bağlantı, tanınan servis veya tehdit sinyali içermeyen yerel port.",
    },
  },
  {
    id: "risk-suspicious",
    category: "risks",
    shortTag: "SUSPICIOUS",
    term: { en: "Yellow — Suspicious", tr: "Sarı — Şüpheli" },
    summary: {
      en: "Not necessarily malware, but weakens privacy or needs your review — e.g. plain HTTP/DNS, an exposed port, or an unexpected inbound connection.",
      tr: "Kesin zararlı demek değildir ancak gizliliği zayıflatır veya kontrol gerektirir — örn. şifresiz HTTP/DNS, ağa açık port veya beklenmeyen gelen bağlantı.",
    },
  },
  {
    id: "risk-danger",
    category: "risks",
    shortTag: "DANGER",
    term: { en: "Red — Danger", tr: "Kırmızı — Tehlikeli" },
    summary: {
      en: "Matched NetEye's offline threat blocklist, used a backdoor port (like 4444), spiked upload traffic, or had a changed SHA-256 hash.",
      tr: "Çevrimdışı tehdit listesiyle eşleşti, arka kapı portu (4444 gibi) kullandı, aşırı veri yükledi veya dosya SHA-256 parmak izi değişti.",
    },
    actionTip: {
      en: "Cut the app or enable Kill-Switch (Ctrl+Shift+K) immediately.",
      tr: "Uygulamanın internetini hemen kesin veya Kill-Switch'i (Ctrl+Shift+K) açın.",
    },
  },

  // Protection Tools
  {
    id: "tool-firewall",
    category: "protection",
    shortTag: "FIREWALL",
    term: { en: "Interactive Firewall", tr: "İnteraktif Güvenlik Duvarı" },
    summary: {
      en: "Lets you allow or permanently block specific apps, domains, IPs, or ports with one click, and asks \"Was That You?\" on risky activity.",
      tr: "Belirli uygulama, alan adı, IP veya portları tek tıkla kalıcı olarak engellemenizi ya da izin vermenizi sağlar; riskli durumlarda size sorar.",
    },
  },
  {
    id: "tool-killswitch",
    category: "protection",
    shortTag: "CTRL+SHIFT+K",
    term: { en: "Emergency Kill-Switch", tr: "Acil Kill-Switch" },
    summary: {
      en: "One-button panic cut that halts all external network traffic immediately while keeping local apps running.",
      tr: "Tek tuşla tüm dış ağ trafiğini anında durduran panik anahtarı; yerel uygulamalar çalışmaya devam eder.",
    },
  },
  {
    id: "tool-doh-dot",
    category: "protection",
    shortTag: "DoH / DoT",
    term: { en: "Encrypted DNS (DoH / DoT)", tr: "Şifreli DNS (DoH / DoT)" },
    summary: {
      en: "Wraps DNS lookups inside HTTPS or TLS encryption and blocks ads, trackers, telemetry, and phishing domains locally.",
      tr: "DNS sorgularını HTTPS veya TLS ile şifreler; reklam, izleyici, telemetri ve oltalama sitelerini cihazınızda engeller.",
    },
  },
  {
    id: "tool-wireguard-tor",
    category: "protection",
    shortTag: "WG / TOR",
    term: { en: "WireGuard VPN & Tor", tr: "WireGuard VPN ve Tor" },
    summary: {
      en: "WireGuard encrypts your traffic through your own fast VPN server (with per-app split tunneling). Tor bounces traffic through multiple relays for strong anonymity.",
      tr: "WireGuard trafiğinizi kendi hızlı VPN sunucunuzdan şifreli geçirir (uygulama bazlı seçilebilir). Tor ise yüksek anonimlik için trafiği çoklu düğümlerden geçirir.",
    },
  },
  {
    id: "tool-browser-shield",
    category: "protection",
    shortTag: "WEBRTC / FP",
    term: {
      en: "WebRTC & Fingerprint Hardening",
      tr: "WebRTC ve Parmak İzi Koruması",
    },
    summary: {
      en: "Stops browsers from leaking your real IP over WebRTC calls and adds micro-noise to Canvas/WebGL/Audio so websites cannot fingerprint your device.",
      tr: "Tarayıcıların WebRTC üzerinden gerçek IP adresinizi sızdırmasını önler; sitelerin cihazınızı tanımasını engellemek için Canvas/WebGL/Ses parmak izlerini maskeler.",
    },
  },
];
