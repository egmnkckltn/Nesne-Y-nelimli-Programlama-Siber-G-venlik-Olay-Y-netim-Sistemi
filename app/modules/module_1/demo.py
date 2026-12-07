from app.modules.module_1.exceptions import (
    AssetNotFoundError,
    AssetValidationError,
    DuplicateAssetError,
    InvalidAssetStateError,
)
from app.modules.module_1.implementations import (
    AssetService,
    NetworkDeviceAsset,
    ServerAsset,
    WorkstationAsset,
)


# Bölüm başlığını konsola biçimli olarak yazdırır.
def print_section(title: str) -> None:
    print()
    print("=" * 60)
    print(title)
    print("=" * 60)


# Demo için örnek varlıklarla doldurulmuş bir servis oluşturur.
def build_sample_service() -> AssetService:
    service = AssetService()
    service.register_asset(ServerAsset("SRV-01", "Web Sunucusu", "10.0.0.10", "Bilgi İşlem", "high", "Ubuntu 24.04", True, [22, 80, 443]))
    service.register_asset(ServerAsset("SRV-02", "Veritabanı", "10.0.0.11", "Bilgi İşlem", "high", "Windows Server 2025", False, [1433]))
    service.register_asset(WorkstationAsset("WS-01", "Muhasebe PC", "10.0.1.20", "Muhasebe", "medium", "ayse.k", False, False))
    service.register_asset(WorkstationAsset("WS-02", "İK Laptop", "10.0.1.21", "İnsan Kaynakları", "low", "mehmet.y"))
    service.register_asset(NetworkDeviceAsset("NET-01", "Ana Güvenlik Duvarı", "10.0.0.1", "Bilgi İşlem", "high", 16, "firewall", 12, "1.4.2"))
    service.register_asset(NetworkDeviceAsset("NET-02", "Kat Anahtarı", "10.0.2.1", "Bilgi İşlem", "medium", 48, "switch", 30, "3.2.0"))
    return service


# Farklı varlık türlerinin aynı arayüzle çok biçimli davranışını gösterir.
def demo_polymorphism(service: AssetService) -> None:
    print_section("1) Çok biçimlilik: her varlık kendi risk puanını ve özetini üretir")
    for asset in service.list_all_assets():
        print(f"{type(asset).__name__:<20} risk={asset.calculate_risk_score():<5} | {asset.get_asset_summary()}")


# Risk analizi ve raporlama metotlarını gösterir.
def demo_risk_analysis(service: AssetService) -> None:
    print_section("2) Risk analizi")
    print(f"Toplam risk: {service.calculate_total_risk()} | Ortalama risk: {service.calculate_average_risk()}")
    print("En riskli 3 varlık:")
    for asset in service.get_risk_ranking(limit=3):
        print(f"  - {asset}")
    print("Birim bazlı risk raporu:")
    for unit, report in service.calculate_unit_risk_report().items():
        print(f"  {unit}: {report}")


# Durum geçişlerini (izole et, geri al, emekli et) gösterir.
def demo_state_transitions(service: AssetService) -> None:
    print_section("3) Durum geçişleri")
    service.isolate_asset("WS-01", "Antivirüs kapalı tespit edildi")
    print(f"İzole edildi: {service.get_asset('WS-01')}")
    service.restore_asset("WS-01", "Antivirüs yeniden etkinleştirildi")
    print(f"Geri alındı: {service.get_asset('WS-01')}")
    service.retire_asset("WS-02")
    print(f"Emekli edildi: {service.get_asset('WS-02')}")
    isolated = service.isolate_high_risk_assets(threshold=8.0)
    print(f"Yüksek riskli olduğu için otomatik izole edilenler: {[a.asset_id for a in isolated]}")


# Hatalı işlemlerin özel istisnalarla nasıl reddedildiğini gösterir.
def demo_error_handling(service: AssetService) -> None:
    print_section("4) Hata yönetimi")
    attempts = [
        ("Olmayan varlığı getirme", lambda: service.get_asset("YOK-99")),
        ("Aynı kimlikle tekrar kayıt", lambda: service.register_asset(ServerAsset("SRV-01", "Kopya", "10.0.9.9", "Bilgi İşlem", "low", "Debian"))),
        ("Geçersiz IP adresi", lambda: ServerAsset("SRV-09", "Hatalı", "999.1.1.1", "Bilgi İşlem", "low", "Debian")),
        ("Emekli varlığı izole etme", lambda: service.isolate_asset("WS-02")),
    ]
    for label, action in attempts:
        try:
            action()
            print(f"{label}: beklenmedik şekilde başarılı")
        except (AssetNotFoundError, DuplicateAssetError, AssetValidationError, InvalidAssetStateError) as exc:
            print(f"{label}: {type(exc).__name__} -> {exc}")


# Modül 1 demosunu baştan sona çalıştırır.
def run_demo() -> None:
    service = build_sample_service()
    demo_polymorphism(service)
    demo_risk_analysis(service)
    demo_state_transitions(service)
    demo_error_handling(service)
    print_section("5) Denetim kaydı (son 5 olay)")
    for entry in service.get_audit_log()[-5:]:
        print(f"  {entry}")


if __name__ == "__main__":
    run_demo()
