from datetime import date, timedelta

from app.modules.module_1.implementations import AssetService, NetworkDeviceAsset, ServerAsset, WorkstationAsset
from app.modules.module_2.exceptions import VulnerabilityModuleError
from app.modules.module_2.implementations import VulnerabilityService
from app.modules.module_2.repository import VulnerabilityRepository


# Modüller arası entegrasyon adımlarının başlığını yazdırır.
def print_step(number: int, title: str) -> None:
    print(f"\n--- Adım {number}: {title} ---")


# Varlık ve zafiyet modüllerini ortak varlık deposuyla birbirine bağlar.
def build_system() -> tuple:
    asset_service = AssetService()
    vulnerability_service = VulnerabilityService(VulnerabilityRepository(), asset_service.repository)
    return asset_service, vulnerability_service


# Varlık ekle -> varlığa zafiyet aç -> olmayan varlığa zafiyet açmayı reddet akışını çalıştırır.
def main() -> None:
    asset_service, vulnerability_service = build_system()
    due = date.today() + timedelta(days=14)

    print_step(1, "Varlıklar envantere ekleniyor")
    asset_service.register_asset(ServerAsset("SRV-01", "Web Sunucusu", "10.0.0.10", "Bilgi İşlem", "high", "Ubuntu 24.04", True, [22, 443]))
    asset_service.register_asset(WorkstationAsset("WS-01", "Muhasebe PC", "10.0.1.20", "Muhasebe", "medium", "ayse.k", False, False))
    asset_service.register_asset(NetworkDeviceAsset("NET-01", "Güvenlik Duvarı", "10.0.0.1", "Bilgi İşlem", "high", 16, "firewall", 12, "1.4.2"))
    for asset in asset_service.list_all_assets():
        print(f"  + {asset}")

    print_step(2, "Kayıtlı varlıklara zafiyet açılıyor")
    created = [
        vulnerability_service.create_software_vulnerability("VUL-01", "SRV-01", "OpenSSL bellek taşması", 9.1, due, "CVE-2026-1234", "openssl"),
        vulnerability_service.create_configuration_vulnerability("VUL-02", "NET-01", "Yönetim arayüzü dışa açık", 7.4, due, "https-admin", "WAN üzerinden erişilebilir"),
        vulnerability_service.create_weak_password_vulnerability("VUL-03", "WS-01", "Varsayılan yerel yönetici parolası", 6.2, due, "admin", "Parola hiç değiştirilmemiş"),
    ]
    for vulnerability in created:
        print(f"  + {vulnerability}")

    print_step(3, "Olmayan varlığa zafiyet açma denemesi")
    try:
        vulnerability_service.create_software_vulnerability("VUL-99", "YOK-99", "Hayali zafiyet", 5.0, due, "CVE-2026-9999", "yok")
        print("  ! Beklenmedik şekilde kabul edildi")
    except VulnerabilityModuleError as exc:
        print(f"  Reddedildi ({type(exc).__name__}): {exc}")

    print_step(4, "Ortak durum özeti")
    print(f"  Varlık sayısı: {asset_service.get_asset_count()} | Ortalama varlık riski: {asset_service.calculate_average_risk()}")
    print(f"  Zafiyet durum özeti: {vulnerability_service.get_status_summary()}")
    for asset in asset_service.get_risk_ranking(limit=3):
        print(f"  {asset.asset_id}: risk {asset.calculate_risk_score()} | açık zafiyet {len(vulnerability_service.get_asset_vulnerabilities(asset.asset_id))}")


if __name__ == "__main__":
    main()
