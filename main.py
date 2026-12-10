from datetime import date, timedelta
from app.modules.module_1.exceptions import DuplicateAssetError
from app.modules.module_1.implementations import AssetService
from app.modules.module_2.exceptions import (
    VulnerabilityLockedError,
    VulnerabilityValidationError,
)
from app.modules.module_2.implementations import VulnerabilityService
from app.modules.module_2.repository import VulnerabilityRepository


# Modül 1 üzerinden farklı türlerde örnek kurum varlıklarını envantere kaydeder.
def setup_sample_assets(asset_service: AssetService) -> None:
    asset_service.register_server(
        asset_id="AST-001",
        name="Web-Portal-Sunucusu",
        ip_address="10.0.1.10",
        owner_unit="Altyapi",
        criticality="high",
        operating_system="Ubuntu 24.04 LTS",
        is_internet_facing=True,
        open_ports=[22, 80, 443, 8080],
        patch_level="outdated",
    )
    asset_service.register_server(
        asset_id="AST-002",
        name="Veritabani-Sunucusu",
        ip_address="10.0.1.20",
        owner_unit="VeriYonetimi",
        criticality="high",
        operating_system="Debian 12",
        is_internet_facing=False,
        open_ports=[22, 5432],
        patch_level="pending",
    )
    asset_service.register_workstation(
        asset_id="AST-003",
        name="Finans-Yonetici-PC",
        ip_address="10.0.2.15",
        owner_unit="Finans",
        criticality="medium",
        username="ayse.yilmaz",
        disk_encrypted=False,
        antivirus_active=True,
        user_role="admin",
    )
    asset_service.register_network_device(
        asset_id="AST-004",
        name="Merkez-Guvenlik-Duvari",
        ip_address="10.0.0.1",
        owner_unit="AgGuvenligi",
        criticality="high",
        port_count=24,
        device_type="firewall",
        active_ports=18,
        firmware_version="4.2.1",
    )


# Modül 2 üzerinden kayıtlı varlıklara bağlı örnek zafiyetleri oluşturur.
def setup_sample_vulnerabilities(vuln_service: VulnerabilityService, today: date) -> None:
    vuln_service.create_software_vulnerability(
        vuln_id="VULN-001",
        asset_id="AST-001",
        title="OpenSSH Uzaktan Kod Calistirma Acigi",
        severity_score=9.4,
        due_date=today + timedelta(days=2),
        cve_id="CVE-2026-1042",
        affected_package="openssh-server",
    )
    vuln_service.create_configuration_vulnerability(
        vuln_id="VULN-002",
        asset_id="AST-001",
        title="TLS 1.0 Protokolu Aktif Birakilmis",
        severity_score=6.8,
        due_date=today + timedelta(days=6),
        service_name="nginx",
        misconfig_detail="ssl_protocols TLSv1 TLSv1.1",
    )
    vuln_service.create_weak_password_vulnerability(
        vuln_id="VULN-003",
        asset_id="AST-003",
        title="Yonetici Hesabinda Zayif Parola Politikasi",
        severity_score=8.7,
        due_date=today - timedelta(days=2),
        account_type="admin",
        policy_issue="Minimum parola uzunlugu 6 karakter",
    )
    vuln_service.create_software_vulnerability(
        vuln_id="VULN-004",
        asset_id="AST-002",
        title="PostgreSQL Yetki Yukseltme Zafiyeti",
        severity_score=8.1,
        due_date=today + timedelta(days=4),
        cve_id="CVE-2026-2218",
        affected_package="postgresql-16",
    )
    vuln_service.create_configuration_vulnerability(
        vuln_id="VULN-005",
        asset_id="AST-004",
        title="Yonetim Arayuzu Ic Aga Fazla Acik",
        severity_score=7.4,
        due_date=today + timedelta(days=5),
        service_name="firewall-mgmt",
        misconfig_detail="HTTPS yonetim portu tum alt aglara acik",
    )


# Her varlık için risk puanı, açık zafiyet sayısı ve toplam eforu birleştirip yazdırır.
def print_integrated_asset_risk_report(
    asset_service: AssetService,
    vuln_service: VulnerabilityService,
) -> None:
    print("\n--- Birlesik Varlik ve Zafiyet Risk Raporu ---")
    for asset in asset_service.list_all_assets():
        asset_vulns = vuln_service.get_asset_vulnerabilities(asset.asset_id)
        open_count = sum(1 for item in asset_vulns if item.status in ("open", "in_fix"))
        fix_effort = vuln_service.calculate_total_fix_effort(asset.asset_id)
        print(f"{asset.get_asset_summary()}")
        print(
            f"  -> Durum: {asset.status} | Toplam Zafiyet: {len(asset_vulns)} | "
            f"Aktif Zafiyet: {open_count} | Tahmini Efor: {fix_effort} saat"
        )


# İki modül arası olay müdahalesini ve çapraz hata kontrollerini çalıştırır.
def run_incident_response_workflow(
    asset_service: AssetService,
    vuln_service: VulnerabilityService,
    today: date,
) -> None:
    print("\n--- Olay Mudahale ve Capraz Dogrulama Akisi ---")
    try:
        vuln_service.create_software_vulnerability(
            vuln_id="VULN-999",
            asset_id="AST-OLMAYAN",
            title="Kayitsiz Varlik Denemesi",
            severity_score=7.0,
            due_date=today + timedelta(days=3),
            cve_id="CVE-2026-9999",
            affected_package="openssl",
        )
    except VulnerabilityValidationError as err:
        print(f"[Capraz Kontrol Basarili] {err}")

    try:
        asset_service.register_server(
            asset_id="AST-999",
            name="Cakisan-IP-Sunucu",
            ip_address="10.0.1.10",
            owner_unit="Altyapi",
            criticality="low",
            operating_system="Ubuntu 22.04",
        )
    except DuplicateAssetError as err:
        print(f"[IP Benzersizlik Kontrolu Basarili] {err}")

    web_server = asset_service.get_asset("AST-001")
    before_risk = web_server.calculate_risk_score()
    asset_service.isolate_asset("AST-001", reason="VULN-001 kritik RCE yamasi uygulanacak")
    isolated_risk = web_server.calculate_risk_score()
    print(f"AST-001 izole edildi -> Risk degisimi: {before_risk} -> {isolated_risk}")

    vuln_service.add_note_to_vulnerability("VULN-001", "Sunucu izole edildi, openssh-server yamasi uygulandi.")
    vuln_service.change_status("VULN-001", "in_fix")
    vuln_service.change_status("VULN-001", "fixed")
    asset_service.restore_asset("AST-001", reason="Kritik yama dogrulandi")
    print(f"VULN-001 kapatildi ve AST-001 tekrar aktif hale getirildi (Durum: {web_server.status}).")

    try:
        vuln_service.update_severity("VULN-001", 5.0)
    except VulnerabilityLockedError as err:
        print(f"[Kilitli Kayit Kontrolu Basarili] {err}")


# Sistem genelindeki istatistikleri, öncelik listesini ve çözüm planlarını özetler.
def print_executive_summary(
    asset_service: AssetService,
    vuln_service: VulnerabilityService,
    today: date,
) -> None:
    print("\n--- Genel Sistem Ozeti ve Cozum Planlari ---")
    print(f"Toplam Varlik Sayisi: {asset_service.get_asset_count()}")
    print(f"Ortalama Varlik Riski: {asset_service.calculate_average_risk()}")
    print(f"Zafiyet Durum Dagilimi: {vuln_service.get_status_summary()}")
    print(f"Zafiyet Onem Dagilimi: {vuln_service.get_severity_distribution()}")
    print(f"Kalan Toplam Duzeltme Eforu: {vuln_service.calculate_total_fix_effort()} saat")

    overdue_items = vuln_service.get_overdue_vulnerabilities(reference_date=today)
    print(f"Gecikmis Zafiyet Sayisi: {len(overdue_items)}")
    for item in overdue_items:
        print(f"  * {item.vuln_id} ({item.asset_id}) -> {abs(item.days_until_due(today))} gun gecikmis")

    print("\nOncelikli Aktif Zafiyetler (Ilk 3):")
    for index, item in enumerate(vuln_service.get_top_critical_vulnerabilities(limit=3), start=1):
        print(f"{index}. {item} | Oncelik: {item.calculate_priority_index()}")

    print("\nCozum Planlari:")
    for line in vuln_service.generate_remediation_report():
        print(f"  - {line}")

    print("\nBirim Bazli Varlik Risk Raporu:")
    for unit, metrics in asset_service.calculate_unit_risk_report().items():
        print(f"  * {unit}: {metrics}")


# Varlık ve Zafiyet modüllerini entegre şekilde çalıştıran ana giriş noktasıdır.
def main() -> None:
    print("==========================================================")
    print("  SIBER GUVENLIK OLAY YONETIM SISTEMI - ENTEGRE CALISTIRMA")
    print("==========================================================")
    today = date.today()
    asset_service = AssetService()
    vuln_repo = VulnerabilityRepository()
    vuln_service = VulnerabilityService(
        repository=vuln_repo,
        asset_repository=asset_service.repository,
    )

    setup_sample_assets(asset_service)
    setup_sample_vulnerabilities(vuln_service, today)
    print_integrated_asset_risk_report(asset_service, vuln_service)
    run_incident_response_workflow(asset_service, vuln_service, today)
    print_executive_summary(asset_service, vuln_service, today)
    print("\nDenetim Kayitlari (Modul 1):")
    for log_entry in asset_service.get_audit_log():
        print(f"  {log_entry}")
    print("\n=== ENTEGRE SENARYO BASARIYLA TAMAMLANDI ===")


if __name__ == "__main__":
    main()