from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from datetime import date, timedelta
import unittest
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

# Zafiyet sınıflarının oluşturulmasını ve alan doğrulamalarını test eder.
class TestVulnerabilityModelsAndValidation(unittest.TestCase):
    # Her test öncesi ortak tarih değerlerini hazırlar.
    def setUp(self) -> None:
        self.today = date.today()
        self.future_date = self.today + timedelta(days=5)
        self.past_date = self.today - timedelta(days=3)

    # Yazılım zafiyeti nesnesinin doğru alanlarla oluştuğunu test eder.
    def test_software_vulnerability_creation_and_normalization(self) -> None:
        vuln = SoftwareVulnerability(
            vuln_id=" VULN-01 ",
            asset_id=" AST-01 ",
            title=" OpenSSL Bellek Hatası ",
            severity_score=8.456,
            due_date=self.future_date,
            cve_id=" cve-2026-1111 ",
            affected_package=" openssl ",
        )
        self.assertEqual(vuln.vuln_id, "VULN-01")
        self.assertEqual(vuln.asset_id, "AST-01")
        self.assertEqual(vuln.title, "OpenSSL Bellek Hatası")
        self.assertEqual(vuln.severity_score, 8.46)
        self.assertEqual(vuln.cve_id, "CVE-2026-1111")
        self.assertEqual(vuln.affected_package, "openssl")
        self.assertEqual(vuln.status, "open")

    # Yapılandırma zafiyeti nesnesinin doğru alanlarla oluştuğunu test eder.
    def test_configuration_vulnerability_creation(self) -> None:
        vuln = ConfigurationVulnerability(
            vuln_id="VULN-02",
            asset_id="AST-02",
            title="Zayıf TLS Ayarı",
            severity_score=6.5,
            due_date=self.future_date,
            service_name="nginx",
            misconfig_detail="TLSv1 aktif",
        )
        self.assertEqual(vuln.service_name, "nginx")
        self.assertEqual(vuln.misconfig_detail, "TLSv1 aktif")
        self.assertIn("nginx", vuln.get_remediation_plan())

    # Zayıf parola zafiyeti nesnesinin doğru alanlarla oluştuğunu test eder.
    def test_weak_password_vulnerability_creation(self) -> None:
        vuln = WeakPasswordVulnerability(
            vuln_id="VULN-03",
            asset_id="AST-03",
            title="Varsayılan Admin Parolası",
            severity_score=9.1,
            due_date=self.future_date,
            account_type="admin",
            policy_issue="Karmaşıklık kuralı yok",
        )
        self.assertEqual(vuln.account_type, "admin")
        self.assertEqual(vuln.policy_issue, "Karmaşıklık kuralı yok")
        self.assertTrue(vuln.is_critical())

    # Sözlük verisinden from_dict sınıf metoduyla nesne üretimini test eder.
    def test_from_dict_factory_method(self) -> None:
        data = {
            "vuln_id": "VULN-04",
            "asset_id": "AST-01",
            "title": "Kernel Yetki Yükseltme",
            "severity_score": 7.8,
            "due_date": self.future_date.isoformat(),
            "cve_id": "CVE-2026-2222",
            "affected_package": "linux-image",
        }
        vuln = SoftwareVulnerability.from_dict(data)
        self.assertIsInstance(vuln, SoftwareVulnerability)
        self.assertEqual(vuln.due_date, self.future_date)
        self.assertEqual(vuln.cve_id, "CVE-2026-2222")

    # Soyut temel sınıftan doğrudan örnek üretilemediğini doğrular.
    def test_abstract_base_class_cannot_be_instantiated(self) -> None:
        with self.assertRaises(TypeError):
            VulnerabilityBase("V1", "A1", "Başlık", 5.0, self.future_date)

    # Boş veya geçersiz kimlik alanlarında hata fırlatıldığını test eder.
    def test_invalid_vuln_id_and_asset_id_raise_validation_error(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("", "AST-01", "Geçerli Başlık", 5.0, self.future_date, "CVE-2026-1", "pkg")
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("VULN-01", "   ", "Geçerli Başlık", 5.0, self.future_date, "CVE-2026-1", "pkg")

    # Çok kısa başlıklarda doğrulama hatası verildiğini test eder.
    def test_invalid_title_raises_validation_error(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            ConfigurationVulnerability("VULN-02", "AST-01", "ab", 5.0, self.future_date, "ssh", "root login")

    # Aralık dışı veya sayısal olmayan önem puanlarını test eder.
    def test_invalid_severity_score_raises_validation_error(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", -0.1, self.future_date, "CVE-2026-1", "pkg")
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", 10.5, self.future_date, "CVE-2026-1", "pkg")
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", True, self.future_date, "CVE-2026-1", "pkg")

    # Geçersiz son tarih ve durum değerlerinde hata fırlatıldığını test eder.
    def test_invalid_due_date_and_status_raise_validation_error(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", 5.0, "2026-12-20", "CVE-2026-1", "pkg")
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", 5.0, self.future_date, "CVE-2026-1", "pkg", status="unknown")

    # Alt sınıflara özgü alan doğrulama kurallarını test eder.
    def test_subclass_specific_property_validations(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", 5.0, self.future_date, "INVALID-123", "pkg")
        with self.assertRaises(VulnerabilityValidationError):
            SoftwareVulnerability("V1", "A1", "Başlık", 5.0, self.future_date, "CVE-2026-1", "")
        with self.assertRaises(VulnerabilityValidationError):
            ConfigurationVulnerability("V2", "A1", "Başlık", 5.0, self.future_date, "", "detay")
        with self.assertRaises(VulnerabilityValidationError):
            WeakPasswordVulnerability("V3", "A1", "Başlık", 5.0, self.future_date, "guest", "kısa şifre")


# Zafiyet durum geçişlerini, tarih hesaplarını ve çok biçimliliği test eder.
class TestVulnerabilityLifecycleAndPolymorphism(unittest.TestCase):
    # Testlerde kullanılacak örnek zafiyet nesnelerini hazırlar.
    def setUp(self) -> None:
        self.today = date.today()
        self.soft_vuln = SoftwareVulnerability(
            "VULN-10", "AST-01", "Apache Açığı", 8.0, self.today + timedelta(days=4), "CVE-2026-3001", "apache2"
        )
        self.conf_vuln = ConfigurationVulnerability(
            "VULN-11", "AST-01", "Açık Port", 7.5, self.today - timedelta(days=2), "firewall", "23/tcp açık"
        )
        self.pass_vuln = WeakPasswordVulnerability(
            "VULN-12", "AST-02", "Admin Şifresi", 8.0, self.today + timedelta(days=1), "admin", "123456 kullanımı"
        )

    # Kurallara uygun durum geçişlerinin çalıştığını test eder.
    def test_valid_status_transitions(self) -> None:
        self.soft_vuln.transition_status("in_fix")
        self.assertEqual(self.soft_vuln.status, "in_fix")
        self.soft_vuln.transition_status("fixed")
        self.assertEqual(self.soft_vuln.status, "fixed")

        self.conf_vuln.transition_status("accepted")
        self.assertEqual(self.conf_vuln.status, "accepted")
        self.conf_vuln.transition_status("open")
        self.assertEqual(self.conf_vuln.status, "open")

    # Kurallara aykırı durum geçişlerinde istisna fırlatıldığını test eder.
    def test_invalid_status_transitions_raise_error(self) -> None:
        with self.assertRaises(InvalidVulnerabilityTransitionError):
            self.soft_vuln.transition_status("fixed")

        self.soft_vuln.transition_status("in_fix")
        self.soft_vuln.transition_status("fixed")
        with self.assertRaises(InvalidVulnerabilityTransitionError):
            self.soft_vuln.transition_status("open")

        with self.assertRaises(VulnerabilityValidationError):
            self.conf_vuln.transition_status("gecersiz")

    # Gecikme durumu ve kalan gün hesaplamalarını test eder.
    def test_overdue_and_days_until_due_calculations(self) -> None:
        self.assertTrue(self.conf_vuln.is_overdue(reference_date=self.today))
        self.assertEqual(self.conf_vuln.days_until_due(reference_date=self.today), -2)
        self.assertFalse(self.soft_vuln.is_overdue(reference_date=self.today))
        self.assertEqual(self.soft_vuln.days_until_due(reference_date=self.today), 4)

        self.conf_vuln.transition_status("accepted")
        self.assertFalse(self.conf_vuln.is_overdue(reference_date=self.today))

    # Zafiyet notlarının eklenmesini ve dışarıdan değiştirilememesini test eder.
    def test_notes_encapsulation_and_validation(self) -> None:
        self.soft_vuln.add_note("İlk analiz tamamlandı.")
        notes = self.soft_vuln.get_notes()
        notes.append("Sahte not")
        self.assertEqual(self.soft_vuln.get_notes(), ["İlk analiz tamamlandı."])

        with self.assertRaises(VulnerabilityValidationError):
            self.soft_vuln.add_note("   ")

    # Statik önem derecesi sınıflandırmasını test eder.
    def test_static_severity_classification_and_critical_check(self) -> None:
        self.assertEqual(VulnerabilityBase.classify_severity(9.5), "critical")
        self.assertEqual(VulnerabilityBase.classify_severity(7.5), "high")
        self.assertEqual(VulnerabilityBase.classify_severity(5.0), "medium")
        self.assertEqual(VulnerabilityBase.classify_severity(2.0), "low")
        with self.assertRaises(VulnerabilityValidationError):
            VulnerabilityBase.classify_severity(12.0)

    # Farklı alt sınıflarda çok biçimli metot sonuçlarını karşılaştırır.
    def test_polymorphic_priority_effort_and_remediation_plan(self) -> None:
        vulnerabilities: list[VulnerabilityBase] = [self.soft_vuln, self.conf_vuln, self.pass_vuln]
        efforts = [item.estimate_fix_effort() for item in vulnerabilities]
        priorities = [item.calculate_priority_index() for item in vulnerabilities]
        plans = [item.get_remediation_plan() for item in vulnerabilities]

        self.assertEqual(efforts, [6, 4, 3])
        self.assertEqual(priorities, [10.0, 8.25, 9.5])
        self.assertEqual(len(plans), 3)
        self.assertTrue(all(isinstance(plan, str) and len(plan) > 0 for plan in plans))

    # Nesne eşitliği ve metin gösterimi metotlarını test eder.
    def test_equality_and_string_representations(self) -> None:
        duplicate_id_vuln = ConfigurationVulnerability(
            "VULN-10", "AST-99", "Farklı Başlık", 3.0, self.today, "dns", "detay"
        )
        self.assertEqual(self.soft_vuln, duplicate_id_vuln)
        self.assertNotEqual(self.soft_vuln, self.conf_vuln)
        self.assertIn("VULN-10", str(self.soft_vuln))
        self.assertIn("SoftwareVulnerability", repr(self.soft_vuln))

# Servis testlerinde varlık doğrulaması için kullanılan basit depo taklidi.
class DummyAssetRepository:
    # Kayıtlı varlık kimliklerini saklar.
    def __init__(self, asset_ids: list[str]) -> None:
        self._asset_ids = set(asset_ids)

    # Varlık kimliğinin kayıtlı olup olmadığını döndürür.
    def exists(self, asset_id: str) -> bool:
        return asset_id in self._asset_ids


# VulnerabilityRepository ekleme, güncelleme, silme ve filtreleme işlemlerini test eder.
class TestVulnerabilityRepository(unittest.TestCase):
    # Her test öncesi örnek depo ve zafiyet kayıtlarını hazırlar.
    def setUp(self) -> None:
        self.today = date.today()
        self.repo = VulnerabilityRepository()
        self.v1 = SoftwareVulnerability(
            "VULN-101", "AST-01", "OpenSSL Açığı", 9.2, self.today + timedelta(days=3), "CVE-2026-4001", "openssl"
        )
        self.v2 = ConfigurationVulnerability(
            "VULN-102", "AST-01", "Zayıf SSH Ayarı", 6.5, self.today - timedelta(days=1), "sshd", "PermitRootLogin yes"
        )
        self.v3 = WeakPasswordVulnerability(
            "VULN-103", "AST-02", "Zayıf Admin Parolası", 8.5, self.today + timedelta(days=2), "admin", "123456 kullanımı"
        )

    # Ekleme, kimlikle getirme, uzunluk ve üyelik kontrollerini test eder.
    def test_add_get_exists_len_and_contains(self) -> None:
        self.repo.add(self.v1)
        self.repo.add(self.v2)
        self.assertEqual(len(self.repo), 2)
        self.assertEqual(self.repo.count(), 2)
        self.assertTrue(self.repo.exists("VULN-101"))
        self.assertIn("VULN-102", self.repo)
        self.assertNotIn("VULN-999", self.repo)
        self.assertEqual(self.repo.get_by_id("VULN-101"), self.v1)

    # Mükerrer kayıt ve geçersiz tür eklemede hata fırlatıldığını test eder.
    def test_duplicate_and_invalid_add_raise_errors(self) -> None:
        self.repo.add(self.v1)
        with self.assertRaises(DuplicateVulnerabilityError):
            self.repo.add(self.v1)
        with self.assertRaises(VulnerabilityValidationError):
            self.repo.add("gecersiz_nesne")

    # Güncelleme, silme ve olmayan kayıt hatalarını test eder.
    def test_update_and_delete_operations(self) -> None:
        self.repo.add(self.v1)
        self.v1.severity_score = 7.4
        self.repo.update(self.v1)
        self.assertEqual(self.repo.get_by_id("VULN-101").severity_score, 7.4)

        self.repo.delete("VULN-101")
        self.assertEqual(len(self.repo), 0)
        with self.assertRaises(VulnerabilityNotFoundError):
            self.repo.get_by_id("VULN-101")
        with self.assertRaises(VulnerabilityNotFoundError):
            self.repo.delete("VULN-101")
        with self.assertRaises(VulnerabilityNotFoundError):
            self.repo.update(self.v2)

    # Varlık kimliği ve durum bazlı filtreleme metotlarını test eder.
    def test_filter_by_asset_and_status(self) -> None:
        self.repo.add(self.v1)
        self.repo.add(self.v2)
        self.repo.add(self.v3)
        self.v2.transition_status("in_fix")
        self.repo.update(self.v2)

        ast1_items = self.repo.filter_by_asset("AST-01")
        self.assertEqual(len(ast1_items), 2)
        self.assertEqual(len(self.repo.filter_by_status("in_fix")), 1)
        self.assertEqual(len(self.repo.filter_by_status("open")), 2)
        with self.assertRaises(VulnerabilityValidationError):
            self.repo.filter_by_status("hatali_durum")

    # Önem puanı eşiği ve aralık filtrelerini test eder.
    def test_filter_by_severity_and_range(self) -> None:
        self.repo.add(self.v1)
        self.repo.add(self.v2)
        self.repo.add(self.v3)

        high_items = self.repo.filter_by_min_severity(8.5)
        self.assertEqual(len(high_items), 2)
        range_items = self.repo.filter_by_severity_range(6.0, 8.6)
        self.assertEqual(len(range_items), 2)

        with self.assertRaises(VulnerabilityValidationError):
            self.repo.filter_by_min_severity(True)
        with self.assertRaises(VulnerabilityValidationError):
            self.repo.filter_by_severity_range(9.0, 5.0)

    # Kritik zafiyetler, gecikmiş kayıtlar ve temizleme işlemini test eder.
    def test_filter_critical_overdue_and_clear(self) -> None:
        self.repo.add(self.v1)
        self.repo.add(self.v2)
        self.repo.add(self.v3)

        self.assertEqual(len(self.repo.filter_critical()), 1)
        self.assertEqual(self.repo.filter_critical()[0].vuln_id, "VULN-101")
        overdue = self.repo.filter_overdue(reference_date=self.today)
        self.assertEqual(len(overdue), 1)
        self.assertEqual(overdue[0].vuln_id, "VULN-102")

        self.repo.clear()
        self.assertEqual(len(self.repo), 0)


# VulnerabilityService iş kuralları ve raporlama metotlarını test eder.
class TestVulnerabilityService(unittest.TestCase):
    # Her test öncesi servis, depo ve varlık kontrolünü hazırlar.
    def setUp(self) -> None:
        self.today = date.today()
        self.repo = VulnerabilityRepository()
        self.asset_repo = DummyAssetRepository(["AST-01", "AST-02"])
        self.service = VulnerabilityService(self.repo, asset_repository=self.asset_repo)

    # Servis kurulumunu ve kayıtlı olmayan varlık kontrolünü test eder.
    def test_service_initialization_and_asset_validation(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            VulnerabilityService("gecersiz_depo")

        with self.assertRaises(VulnerabilityValidationError):
            self.service.create_software_vulnerability(
                "VULN-201", "AST-YOK", "Geçersiz Varlık", 7.0, self.today + timedelta(days=5), "CVE-2026-5001", "curl"
            )

    # Servis üzerinden üç farklı zafiyet türünün oluşturulmasını test eder.
    def test_create_methods_register_vulnerabilities(self) -> None:
        v1 = self.service.create_software_vulnerability(
            "VULN-201", "AST-01", "Curl Açığı", 9.0, self.today + timedelta(days=4), "CVE-2026-5001", "curl"
        )
        v2 = self.service.create_configuration_vulnerability(
            "VULN-202", "AST-01", "Açık Dizin Listeleme", 6.0, self.today + timedelta(days=6), "apache", "Indexes On"
        )
        v3 = self.service.create_weak_password_vulnerability(
            "VULN-203", "AST-02", "Varsayılan Servis Şifresi", 8.5, self.today + timedelta(days=2), "admin", "Kısa parola"
        )
        self.assertEqual(self.repo.count(), 3)
        self.assertEqual(self.service.get_vulnerability("VULN-201"), v1)
        self.assertEqual(len(self.service.get_asset_vulnerabilities("AST-01")), 2)
        self.assertEqual(v2.service_name, "apache")
        self.assertEqual(v3.account_type, "admin")

    # Durum güncelleme ve giderilmiş kaydın kilitlenmesini test eder.
    def test_change_status_and_locked_vulnerability(self) -> None:
        self.service.create_software_vulnerability(
            "VULN-204", "AST-01", "Nginx Açığı", 8.0, self.today + timedelta(days=5), "CVE-2026-5002", "nginx"
        )
        self.service.change_status("VULN-204", "in_fix")
        self.service.change_status("VULN-204", "fixed")
        self.assertEqual(self.service.get_vulnerability("VULN-204").status, "fixed")

        with self.assertRaises(VulnerabilityLockedError):
            self.service.change_status("VULN-204", "open")
        with self.assertRaises(VulnerabilityLockedError):
            self.service.update_severity("VULN-204", 9.5)

    # Açık zafiyette puan güncelleme, not ekleme ve silmeyi test eder.
    def test_update_severity_add_note_and_remove(self) -> None:
        self.service.create_configuration_vulnerability(
            "VULN-205", "AST-02", "TLS Ayarı", 5.5, self.today + timedelta(days=3), "nginx", "TLSv1 aktif"
        )
        updated = self.service.update_severity("VULN-205", 7.8)
        self.assertEqual(updated.severity_score, 7.8)

        self.service.add_note_to_vulnerability("VULN-205", "Konfigürasyon güncellenecek.")
        self.assertEqual(updated.get_notes(), ["Konfigürasyon güncellenecek."])

        self.service.remove_vulnerability("VULN-205")
        self.assertFalse(self.repo.exists("VULN-205"))

    # En kritik aktif zafiyetlerin öncelik indeksine göre sıralanmasını test eder.
    def test_top_critical_vulnerabilities_and_invalid_limit(self) -> None:
        self.service.create_software_vulnerability(
            "VULN-206", "AST-01", "Kritik RCE", 9.0, self.today + timedelta(days=2), "CVE-2026-5003", "openssh"
        )
        self.service.create_configuration_vulnerability(
            "VULN-207", "AST-01", "Orta Yapılandırma", 6.0, self.today + timedelta(days=5), "redis", "Auth kapalı"
        )
        self.service.create_weak_password_vulnerability(
            "VULN-208", "AST-02", "Zayıf Admin", 8.5, self.today + timedelta(days=1), "admin", "Basit parola"
        )

        top_two = self.service.get_top_critical_vulnerabilities(limit=2)
        self.assertEqual([item.vuln_id for item in top_two], ["VULN-206", "VULN-208"])
        with self.assertRaises(VulnerabilityValidationError):
            self.service.get_top_critical_vulnerabilities(limit=0)

    # Toplam düzeltme eforu ve çok biçimli çözüm raporu üretimini test eder.
    def test_calculate_total_fix_effort_and_remediation_report(self) -> None:
        self.service.create_software_vulnerability(
            "VULN-209", "AST-01", "Paket Açığı", 8.2, self.today + timedelta(days=3), "CVE-2026-5004", "sudo"
        )
        self.service.create_configuration_vulnerability(
            "VULN-210", "AST-01", "Port Açığı", 6.4, self.today + timedelta(days=4), "ufw", "21/tcp açık"
        )
        self.assertEqual(self.service.calculate_total_fix_effort("AST-01"), 8)
        report = self.service.generate_remediation_report("AST-01")
        self.assertEqual(len(report), 2)
        self.assertIn("VULN-209", report[0])
        self.assertIn("sudo", report[0])

    # Durum ve önem seviyesi dağılım özetlerini test eder.
    def test_status_summary_and_severity_distribution(self) -> None:
        self.service.create_software_vulnerability(
            "VULN-211", "AST-01", "Kritik Açık", 9.4, self.today + timedelta(days=2), "CVE-2026-5005", "kernel"
        )
        self.service.create_configuration_vulnerability(
            "VULN-212", "AST-02", "Düşük Açık", 3.2, self.today + timedelta(days=9), "ftp", "Banner bilgisi"
        )
        self.service.change_status("VULN-211", "in_fix")

        status_summary = self.service.get_status_summary()
        severity_dist = self.service.get_severity_distribution()
        self.assertEqual(status_summary["in_fix"], 1)
        self.assertEqual(status_summary["open"], 1)
        self.assertEqual(severity_dist["critical"], 1)
        self.assertEqual(severity_dist["low"], 1)
# Yalnızca get_by_id sunan harici varlık deposu davranışını taklit eder.
class GetByIdOnlyAssetRepository:
    # Geçerli varlık kimliklerini saklar.
    def __init__(self, asset_ids: list[str]) -> None:
        self._asset_ids = set(asset_ids)

    # Varlık yoksa hata fırlatır, varsa kimliği döndürür.
    def get_by_id(self, asset_id: str) -> str:
        if asset_id not in self._asset_ids:
            raise KeyError(asset_id)
        return asset_id


# Alt sınıf sınır değerlerini ve servis kenar senaryolarını test eder.
class TestVulnerabilityEdgeCases(unittest.TestCase):
    # Her test öncesi ortak tarih ve servis nesnelerini hazırlar.
    def setUp(self) -> None:
        self.today = date.today()
        self.repo = VulnerabilityRepository()
        self.service = VulnerabilityService(self.repo)

    # Tüm alt sınıfların farklı puan ve hesap türlerindeki efor hesaplarını test eder.
    def test_fix_effort_and_priority_boundaries(self) -> None:
        low_soft = SoftwareVulnerability(
            "V-301", "AST-01", "Düşük Paket Hatası", 3.5, self.today + timedelta(days=5), "CVE-2026-6001", "zlib"
        )
        mid_soft = SoftwareVulnerability(
            "V-302", "AST-01", "Orta Paket Hatası", 6.0, self.today + timedelta(days=5), "CVE-2026-6002", "curl"
        )
        low_conf = ConfigurationVulnerability(
            "V-303", "AST-01", "Düşük Yapılandırma", 5.0, self.today + timedelta(days=5), "dns", "Banner açık"
        )
        user_pass = WeakPasswordVulnerability(
            "V-304", "AST-02", "Standart Kullanıcı Parolası", 6.0, self.today + timedelta(days=5), "user", "Kısa şifre"
        )
        svc_pass = WeakPasswordVulnerability(
            "V-305", "AST-02", "Servis Hesabı Parolası", 7.0, self.today + timedelta(days=5), "service", "Süresiz parola"
        )

        self.assertEqual(low_soft.estimate_fix_effort(), 2)
        self.assertEqual(mid_soft.estimate_fix_effort(), 4)
        self.assertEqual(low_conf.estimate_fix_effort(), 2)
        self.assertEqual(user_pass.estimate_fix_effort(), 1)
        self.assertEqual(svc_pass.estimate_fix_effort(), 1)
        self.assertEqual(user_pass.calculate_priority_index(), 6.5)
        self.assertEqual(svc_pass.calculate_priority_index(), 7.5)

    # Yapılandırma ve parola alt sınıflarının from_dict üretimini test eder.
    def test_configuration_and_weak_password_from_dict(self) -> None:
        conf = ConfigurationVulnerability.from_dict(
            {
                "vuln_id": "V-306",
                "asset_id": "AST-01",
                "title": "Hatalı CORS Ayarı",
                "severity_score": 6.2,
                "due_date": (self.today + timedelta(days=3)).isoformat(),
                "service_name": "api-gateway",
                "misconfig_detail": "Access-Control-Allow-Origin *",
            }
        )
        weak = WeakPasswordVulnerability.from_dict(
            {
                "vuln_id": "V-307",
                "asset_id": "AST-02",
                "title": "Zayıf Servis Parolası",
                "severity_score": 7.4,
                "due_date": (self.today + timedelta(days=2)).isoformat(),
                "account_type": "service",
                "policy_issue": "Varsayılan parola değiştirilmemiş",
            }
        )
        self.assertEqual(conf.service_name, "api-gateway")
        self.assertIn("api-gateway", str(conf))
        self.assertEqual(weak.account_type, "service")
        self.assertIn("service", str(weak))

    # Yalnızca get_by_id metoduna sahip varlık deposu ile doğrulamayı test eder.
    def test_service_asset_validation_with_get_by_id_fallback(self) -> None:
        fallback_repo = GetByIdOnlyAssetRepository(["AST-10"])
        service = VulnerabilityService(VulnerabilityRepository(), asset_repository=fallback_repo)
        created = service.create_configuration_vulnerability(
            "V-308", "AST-10", "SSH Port Açığı", 6.5, self.today + timedelta(days=4), "sshd", "Port 22 herkese açık"
        )
        self.assertEqual(created.asset_id, "AST-10")
        with self.assertRaises(VulnerabilityValidationError):
            service.create_configuration_vulnerability(
                "V-309", "AST-99", "Kayıtsız Varlık", 6.5, self.today + timedelta(days=4), "sshd", "Hata testi"
            )

    # Kapatılmış ve kabul edilmiş zafiyetlerin efor ve öncelik listesi dışında kalmasını test eder.
    def test_closed_and_accepted_excluded_from_effort_and_top_critical(self) -> None:
        self.service.create_software_vulnerability(
            "V-310", "AST-01", "Kapatılacak Açık", 9.5, self.today + timedelta(days=2), "CVE-2026-6010", "openssl"
        )
        self.service.create_configuration_vulnerability(
            "V-311", "AST-01", "Kabul Edilen Risk", 7.8, self.today + timedelta(days=3), "nginx", "Eski şifreleme"
        )
        self.service.create_weak_password_vulnerability(
            "V-312", "AST-02", "Aktif Zafiyet", 8.0, self.today - timedelta(days=1), "admin", "Basit parola"
        )
        self.service.change_status("V-310", "in_fix")
        self.service.change_status("V-310", "fixed")
        self.service.change_status("V-311", "accepted")

        self.assertEqual(self.service.calculate_total_fix_effort(), 3)
        top_items = self.service.get_top_critical_vulnerabilities(limit=5)
        self.assertEqual([item.vuln_id for item in top_items], ["V-312"])
        overdue = self.service.get_overdue_vulnerabilities(reference_date=self.today)
        self.assertEqual([item.vuln_id for item in overdue], ["V-312"])

    # Geçersiz nesne kaydı ve bulunamayan kayıt hatalarını test eder.
    def test_invalid_inputs_and_missing_records_in_service_and_repo(self) -> None:
        with self.assertRaises(VulnerabilityValidationError):
            self.service.register_vulnerability("gecersiz")
        with self.assertRaises(VulnerabilityValidationError):
            self.repo.update("gecersiz")
        with self.assertRaises(VulnerabilityNotFoundError):
            self.service.update_severity("V-404", 5.0)
        with self.assertRaises(VulnerabilityNotFoundError):
            self.service.add_note_to_vulnerability("V-404", "Not eklenemez")
if __name__ == "__main__":
    unittest.main()