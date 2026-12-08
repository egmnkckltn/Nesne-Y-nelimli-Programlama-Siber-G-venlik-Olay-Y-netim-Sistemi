from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from datetime import date, timedelta
import unittest
from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import (
    InvalidVulnerabilityTransitionError,
    VulnerabilityValidationError,
)
from app.modules.module_2.implementations import (
    ConfigurationVulnerability,
    SoftwareVulnerability,
    WeakPasswordVulnerability,
)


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


if __name__ == "__main__":
    unittest.main()