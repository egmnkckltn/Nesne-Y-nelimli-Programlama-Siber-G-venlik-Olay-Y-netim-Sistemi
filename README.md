# Siber Güvenlik Olay Yönetim Sistemi (Cyber Security Incident Management System)

**Ekip adı:** 20 – MenTan
**Ders:** Hitit Üniversitesi – Nesne Yönelimli Programlama (2026 Güz)  
**Proje konusu:** Siber Güvenlik Olay Yönetim Sistemi

Bir kurumun bilişim varlıklarını ve bu varlıklardaki zafiyetleri takip eden simülasyon sistemi. Gerçek ağ taraması yapılmaz; bütün veriler simülasyondur.

## Ekip Üyeleri ve Modüller

| Üye | GitHub | Modül |
|---|---|---|
| Ömer Tan | `omertan5` | Modül 1 – Varlık Yönetimi (`app/modules/module_1`) |
| Egemen Küçükaltun | `egmnkckltn` | Modül 2 – Zafiyet Yönetimi (`app/modules/module_2`) |

## Bağımlılıklar

- **Python 3.10 veya üzeri** (proje Python 3.15.0a3 ile test edilmiştir).
- **Ek kütüphane yoktur.** Yalnızca Python standart kütüphanesi kullanılır (`abc`, `ipaddress`, `json`, `datetime`, `pathlib`, `typing`, `unittest`, `tempfile`). `pip install` gerekmez.

## Kurulum ve Çalıştırma

Tüm komutlar projenin kök klasöründen (`main.py` dosyasının bulunduğu klasör) çalıştırılır.

```bash
# 1) Projeyi indirin
git clone https://github.com/egmnkckltn/Nesne-Y-nelimli-Programlama-Siber-G-venlik-Olay-Y-netim-Sistemi.git
cd Nesne-Y-nelimli-Programlama-Siber-G-venlik-Olay-Y-netim-Sistemi

# 2) Modüller arası entegrasyon senaryosu
python main.py

# 3) Modül demoları
python -m app.modules.module_1.demo
python -m app.modules.module_2.demo

# 4) Testler
python -m unittest discover -s tests -t . -v     # bütün testler
python -m unittest tests.test_module_1 -v         # yalnızca Modül 1
python -m unittest tests.test_module_2 -v         # yalnızca Modül 2
```

> Not: Demolar `python -m ...` biçiminde çalıştırılmalıdır; `python app/modules/module_1/demo.py` biçimi `app` paketini bulamaz.
> Windows'ta `python` yerine `py` komutu da kullanılabilir.

## Entegrasyon Senaryosu (`main.py`)

1. Varlıklar envantere eklenir (Modül 1 → `AssetService`).
2. Kayıtlı varlıklara zafiyet kaydı açılır (Modül 2 → Modül 1: zafiyet servisi varlığı ortak varlık deposunda arar).
3. Olmayan bir varlığa zafiyet açma denemesi reddedilir.
4. Varlık riskleri ile açık zafiyet sayıları birlikte özetlenir.

## Kim Neyi Yazdı

**Ömer Tan (`omertan5`) – Modül 1: Varlık Yönetimi**
- `app/modules/module_1/exceptions.py`: `AssetError`, `AssetValidationError`, `InvalidAssetStateError`, `AssetNotFoundError`, `DuplicateAssetError`
- `app/modules/module_1/base.py`: `AssetBase` soyut sınıfı
- `app/modules/module_1/implementations.py`: `ServerAsset`, `WorkstationAsset`, `NetworkDeviceAsset` alt sınıfları ve `AssetService` servis sınıfı
- `app/modules/module_1/repository.py`: `AssetRepository`
- `app/modules/module_1/demo.py`: Modül 1 demosu
- `tests/test_module_1.py`: Modül 1 testleri (varlık oluşturma, geçersiz IP biçimi, izolasyon durumu, repository ve servis testleri)
- `main.py`: entegrasyon senaryosunun tamamı (adım 1–4)

**Egemen Küçükaltun (`egmnkckltn`) – Modül 2: Zafiyet Yönetimi**
- `app/modules/module_2/exceptions.py`: `VulnerabilityModuleError`, `VulnerabilityValidationError`, `VulnerabilityNotFoundError`, `InvalidVulnerabilityTransitionError`, `DuplicateVulnerabilityError`, `VulnerabilityLockedError`
- `app/modules/module_2/base.py`: `VulnerabilityBase` soyut sınıfı
- `app/modules/module_2/implementations.py`: `SoftwareVulnerability`, `ConfigurationVulnerability`, `WeakPasswordVulnerability` alt sınıfları ve `VulnerabilityService` servis sınıfı
- `app/modules/module_2/repository.py`: `VulnerabilityRepository`
- `app/modules/module_2/demo.py`: Modül 2 demosu
- `tests/test_module_2.py`: Modül 2 testleri

## Klasör Yapısı

```
main.py
app/modules/module_1/   # Varlık yönetimi: base, implementations, repository, exceptions, demo
app/modules/module_2/   # Zafiyet yönetimi: base, implementations, repository, exceptions, demo
tests/                  # test_module_1.py, test_module_2.py
```
