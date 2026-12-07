from datetime import date, timedelta
from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import (
    DuplicateVulnerabilityError,
    InvalidVulnerabilityTransitionError,
    VulnerabilityLockedError,
    VulnerabilityNotFoundError,
    VulnerabilityValidationError,
)
from app.modules.module_2.implementations import (
    ConfigurationVulnerability,
    SoftwareVulnerability,
    VulnerabilityService,
    WeakPasswordVulnerability,
)
from app.modules.module_2.repository import VulnerabilityRepository


# Demo sırasında varlık kimliği doğrulaması yapmak için basit yardımcı sınıfı tanımlar.
class DemoAssetRegistry:
    # Kayıtlı varlık kimlikleri kümesini başlatır.
    def __init__(self, asset_ids: list[str]) -> None:
        self._asset_ids = set(asset_ids)

    # Verilen varlık kimliğinin kayıtlı olup olmadığını kontrol eder.
    def exists(self, asset_id: str) -> bool:
        return asset_id in self._asset_ids


# Farklı zafiyet alt sınıfları üzerinde çok biçimli metot çağrılarını gösterir.
def demonstrate_polymorphism(vulnerabilities: list[VulnerabilityBase]) -> None:
    print("\n--- Çok Biçimlilik (Polymorphism) Senaryosu 1: Tür Bağımsız Analiz ---")
    total_effort = 0
    for vuln in vulnerabilities:
        plan = vuln.get_remediation_plan()
        effort = vuln.estimate_fix_effort()
        priority = vuln.calculate_priority_index()
        total_effort += effort
        print(f"{vuln}")
        print(f"  -> Öncelik İndeksi: {priority} | Tahmini Süre: {effort} saat")
        print(f"  -> Çözüm Planı: {plan}")
    print(f"Seçili zafiyetler için toplam tahmini efor: {total_effort} saat")


# Servis katmanının farklı zafiyet türlerini tek arayüzle işleyişini gösterir.
def demonstrate_service_polymorphism(service: VulnerabilityService) -> None:
    print("\n--- Çok Biçimlilik (Polymorphism) Senaryosu 2: Servis Raporlama ---")
    report_lines = service.generate_remediation_report()
    for line in report_lines:
        print(line)
    print("\nEn Kritik Aktif Zafiyetler (Öncelik Sıralı):")
    top_items = service.get_top_critical_vulnerabilities(limit=3)
    for index, item in enumerate(top_items, start=1):
        print(f"{index}. [{item.vuln_id}] {item.title} -> İndeks: {item.calculate_priority_index()}")


# Geçersiz giriş ve iş kuralı ihlallerinde fırlatılan istisnaları test eder.
def demonstrate_error_handling(service: VulnerabilityService, repo: VulnerabilityRepository) -> None:
    print("\n--- Hata Yönetimi ve Doğrulama Senaryoları ---")
    today = date.today()
    try:
        service.create_software_vulnerability(
            vuln_id="VULN-999",
            asset_id="AST-BILINMEYEN",
            title="Tanımsız Varlık Testi",
            severity_score=7.5,
            due_date=today + timedelta(days=5),
            cve_id="CVE-2026-9999",
            affected_package="openssl",
        )
    except VulnerabilityValidationError as err:
        print(f"[Yakalandı - Varlık Kontrolü] {err}")

    try:
        existing = repo.get_by_id("VULN-001")
        repo.add(existing)
    except DuplicateVulnerabilityError as err:
        print(f"[Yakalandı - Mükerrer Kayıt] {err}")

    try:
        service.change_status("VULN-002", "fixed")
    except InvalidVulnerabilityTransitionError as err:
        print(f"[Yakalandı - Geçersiz Durum Geçişi] {err}")

    try:
        service.change_status("VULN-002", "in_fix")
        service.change_status("VULN-002", "fixed")
        service.update_severity("VULN-002", 9.5)
    except VulnerabilityLockedError as err:
        print(f"[Yakalandı - Kilitli Kayıt] {err}")

    try:
        service.get_vulnerability("VULN-404")
    except VulnerabilityNotFoundError as err:
        print(f"[Yakalandı - Kayıt Bulunamadı] {err}")


# Modül 2 zafiyet yönetimi akışını baştan sona çalıştırır.
def run_module_2_demo() -> None:
    print("=== MODÜL 2: ZAFİYET YÖNETİMİ DEMO SENARYOSU ===")
    today = date.today()
    asset_registry = DemoAssetRegistry(["AST-001", "AST-002", "AST-003"])
    repo = VulnerabilityRepository()
    service = VulnerabilityService(repository=repo, asset_repository=asset_registry)

    v1 = service.create_software_vulnerability(
        vuln_id="VULN-001",
        asset_id="AST-001",
        title="OpenSSH Uzaktan Kod Çalıştırma Açığı",
        severity_score=9.4,
        due_date=today + timedelta(days=3),
        cve_id="CVE-2026-1042",
        affected_package="openssh-server",
    )
    v2 = service.create_configuration_vulnerability(
        vuln_id="VULN-002",
        asset_id="AST-001",
        title="TLS 1.0 Protokolü Aktif Bırakılmış",
        severity_score=6.8,
        due_date=today + timedelta(days=7),
        service_name="nginx",
        misconfig_detail="ssl_protocols TLSv1 TLSv1.1",
    )
    v3 = service.create_weak_password_vulnerability(
        vuln_id="VULN-003",
        asset_id="AST-002",
        title="Yönetici Hesabında Varsayılan Parola",
        severity_score=8.9,
        due_date=today - timedelta(days=2),
        account_type="admin",
        policy_issue="Minimum parola uzunluğu 6 karakter",
    )
    v4 = SoftwareVulnerability.from_dict(
        {
            "vuln_id": "VULN-004",
            "asset_id": "AST-003",
            "title": "Eski Kernel Sürümü Yetki Yükseltme",
            "severity_score": 7.8,
            "due_date": (today + timedelta(days=10)).isoformat(),
            "cve_id": "CVE-2026-2210",
            "affected_package": "linux-image-generic",
        }
    )
    service.register_vulnerability(v4)

    service.add_note_to_vulnerability("VULN-001", "Yama paketi test ortamında doğrulandı.")
    service.add_note_to_vulnerability("VULN-003", "SOC ekibi acil parola sıfırlama talep etti.")
    service.change_status("VULN-001", "in_fix")

    demonstrate_polymorphism([v1, v2, v3, v4])
    demonstrate_service_polymorphism(service)

    print("\n--- Filtreleme ve İstatistik Özetleri ---")
    overdue_list = service.get_overdue_vulnerabilities(reference_date=today)
    print(f"Gecikmiş zafiyet sayısı: {len(overdue_list)}")
    for item in overdue_list:
        print(f"  * {item.vuln_id} ({item.days_until_due(today)} gün gecikmiş)")

    high_range = repo.filter_by_severity_range(7.0, 9.0)
    print(f"7.0 - 9.0 puan aralığındaki zafiyet sayısı: {len(high_range)}")
    print(f"VULN-001 notları: {v1.get_notes()}")

    ast1_vulns = service.get_asset_vulnerabilities("AST-001")
    print(f"AST-001 varlığına ait zafiyet sayısı: {len(ast1_vulns)}")
    print(f"AST-001 açık zafiyet toplam eforu: {service.calculate_total_fix_effort('AST-001')} saat")
    print(f"Durum dağılımı: {service.get_status_summary()}")
    print(f"Önem seviyesi dağılımı: {service.get_severity_distribution()}")

    demonstrate_error_handling(service, repo)
    print("\n=== MODÜL 2 DEMO TAMAMLANDI ===")


if __name__ == "__main__":
    run_module_2_demo()