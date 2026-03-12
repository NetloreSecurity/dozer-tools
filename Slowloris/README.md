# Slowloris — Slow HTTP DoS Module

> **Part of the DoZER Offensive Security Platform**  
> Developed by [Netlore Security](https://netloresecurity.com)

---

> **YASAL UYARI:** Bu araç yalnızca eğitim ve yetkili penetrasyon testi amacıyla
> geliştirilmiştir. Yalnızca kendi kontrolünüzdeki veya açık yazılı izin
> aldığınız sistemlerde kullanınız. Yetkisiz kullanım yasaldır.

---

## Nedir?

Slowloris, Apache gibi **thread-per-connection** modeliyle çalışan HTTP
sunucularını hedef alan bir Yavaş HTTP DoS (Denial of Service) saldırısıdır.
Sunucuyu veri sellemiyle değil; kasıtlı olarak **yarım bırakılmış HTTP
istekleriyle** meşgul ederek diğer kullanıcılara yanıt vermesini engeller.

### Saldırı Prensibi

1. Hedefe çok sayıda TCP bağlantısı açılır.
2. Her bağlantıya bitiş dizisi (`\r\n\r\n`) içermeyen eksik bir HTTP GET isteği gönderilir; sunucu devamını bekler.
3. Bağlantılar kopmasın diye periyodik olarak sahte HTTP başlık satırları gönderilir.
4. Sunucunun thread havuzu dolduğunda yeni kullanıcı bağlantıları reddedilir.

### Etkilenen / Etkilenmeyen Sunucular

| Durum | Sunucular |
|---|---|
| Savunmasız | Apache (`mod_reqtimeout` kapalıyken) |
| Dayanıklı | Nginx, lighttpd, Node.js (event-loop tabanlı) |

---

## Kurulum

Harici bağımlılık yoktur. Yalnızca **Python 3.7+** gereklidir.

```bash
git clone <repo-url>
cd slowloris
```

---

## Kullanım

```bash
python slowloris.py <HEDEF_IP> [seçenekler]
```

### Parametreler

| Parametre | Kısa | Varsayılan | Açıklama |
|---|---|---|---|
| `HEDEF_IP` | — | zorunlu | Hedef IP veya hostname |
| `--port` | `-p` | `80` | Hedef HTTP port numarası |
| `--sockets` | `-s` | `200` | Eş zamanlı bağlantı sayısı |
| `--timeout` | `-t` | `0` (sonsuz) | Saldırı süresi (saniye) |
| `--interval` | `-i` | `15.0` | Keep-alive tur aralığı (saniye) |
| `--verbose` | `-v` | kapalı | Ayrıntılı debug çıktısı |

### Örnekler

```bash
# Temel kullanım — varsayılan 200 bağlantı, sonsuz süre
python slowloris.py 192.168.1.10

# Port, bağlantı sayısı ve süre belirterek
python slowloris.py 192.168.1.10 -p 8080 -s 500 -t 300

# Ayrıntılı çıktıyla
python slowloris.py 192.168.1.10 --verbose
```

---

## Test Ortamı Kurma

Aracı yalnızca kendi kontrolünüzdeki bir ortamda test ediniz.

1. **Hedef sunucu:** Yerel bir makinede Apache kurun ve `mod_reqtimeout` modülünü devre dışı bırakın.
2. **IP tespiti:** Hedef makinede `ipconfig` (Windows) veya `ip a` (Linux) komutuyla IP adresini öğrenin.
3. **Bağlantı testi:** Tarayıcıdan `http://<hedef-ip>:80` adresinin ulaşılabilir olduğunu doğrulayın.
4. **Saldırıyı başlatın:** `python slowloris.py <hedef-ip>` komutunu çalıştırın; ardından sayfayı yenilediğinizde sunucunun yanıt vermediğini gözlemleyebilirsiniz.

---

## Proje Yapısı

```
slowloris/
├── slowloris.py   # Ana modül ve CLI giriş noktası
└── README.md
```

---

## Lisans

MIT License — Copyright (c) 2024 Netlore Security

Detaylar için kaynak dosyasının başına bakınız.
