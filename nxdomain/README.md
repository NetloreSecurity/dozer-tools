# NXDOMAIN — DNS NXDOMAIN Flood Module

> **Part of the DoZER Offensive Security Platform**  
> Developed by [Netlore Security](https://netloresecurity.com)

---

> **YASAL UYARI:** Bu araç yalnızca eğitim ve yetkili penetrasyon testi amacıyla
> geliştirilmiştir. Yalnızca kendi kontrolünüzdeki veya açık yazılı izin
> aldığınız sistemlerde kullanınız. Yetkisiz kullanım yasadışıdır.

---

## Nedir?

NXDOMAIN flood, bir DNS sunucusuna **var olmayan (rastgele) subdomain** sorguları
göndererek sunucunun her sorgu için cache kontrolü ve gerekirse authoritative
sorgusu yapmasını tetikler. Her sorgu benzersiz olduğu için cache kullanılamaz;
sunucu CPU ve ağ kaynağı tüketir.

### Saldırı Prensibi

1. Hedef domain’in 53 portunda DNS sunucusu olup olmadığı kontrol edilir.
2. Birkaç rastgele subdomain sorgusu ile sunucunun NXDOMAIN döndürüp döndürmediği (açıklık) test edilir.
3. Açıksa, çok sayıda thread ile sürekli rastgele subdomain sorguları gönderilir (flood).
4. Durdurmak için Ctrl+C kullanılır.

### Hibrit Mimari

| Katman | Dil | Görev |
|--------|-----|--------|
| CLI ve kontroller | Python | Argüman, port 53 kontrolü, açıklık testi, banner, C kütüphanesini yükleme |
| Flood engine | C | `pthread` ile çok thread’li UDP DNS flood (yüksek performans) |

Python tarafı `ctypes` ile `nxdomain_flood.so` kütüphanesini yükleyip `start_flood(domain, resolver_ip, thread_count)` çağırır.

---

## Gereksinimler

- **Python 3.7+** (sadece standart kütüphane)
- **Linux / POSIX** (C engine için): `gcc`, `pthread`
- Windows’ta yalnızca Python kontrolleri (port/açıklık testi) çalışır; flood için Linux’ta derleme gerekir.

---

## Kurulum ve Derleme

```bash
cd nxdomain
make
```

Bu komut `nxdomain_flood.so` dosyasını üretir. Derleme başarısız olursa Python aracı “.so bulunamadı” hatası verir.

---

## Kullanım

```bash
python nxdomain.py <DOMAIN>
```

### Parametreler

| Parametre | Açıklama |
|-----------|----------|
| `DOMAIN` | Hedef domain (örn. `example.com`). Bu domain çözülür, 53 portu ve NXDOMAIN açıklığı kontrol edilir; ardından flood bu hedefe yönlendirilir. |

Başka parametre yoktur. Thread sayısı otomatik hesaplanır (`cpu_count * 50`).

### Örnekler

```bash
# Derleme (Linux)
make

# Çalıştırma
python nxdomain.py example.com
```

Çıktı: Önce hata mesajları (port kapalı / etkilenmiyor) veya banner + “Flood başlatıldı.”; flood sırasında stdout’a ek çıktı yazılmaz. Durdurmak için **Ctrl+C**.

---

## Proje Yapısı

```
nxdomain/
├── nxdomain.py        # Python CLI, kontroller, ctypes köprüsü
├── nxdomain_flood.c   # C flood engine (pthread + raw UDP)
├── Makefile           # gcc ile .so derleme
└── README.md
```

---

## Lisans

MIT License — Copyright (c) 2024 Netlore Security

Detaylar için kaynak dosyalarının başına bakınız.
