from datetime import date
from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import VulnerabilityValidationError


# Yazılım ve paket kaynaklı güvenlik zafiyetlerini temsil eder.
class SoftwareVulnerability(VulnerabilityBase):
    # Yazılım zafiyeti niteliklerini doğrular ve başlatır.
    def __init__(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        cve_id: str,
        affected_package: str,
        status: str = "open",
    ):
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.cve_id = cve_id
        self.affected_package = affected_package

    # CVE numarasını döndürür.
    @property
    def cve_id(self) -> str:
        return self._cve_id

    # CVE numarasını CVE- ön ekine göre doğrular ve atar.
    @cve_id.setter
    def cve_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip().upper().startswith("CVE-"):
            raise VulnerabilityValidationError("Geçersiz CVE kodu. Örnek: CVE-2024-1234")
        self._cve_id = value.strip().upper()

    # Etkilenen paket adını döndürür.
    @property
    def affected_package(self) -> str:
        return self._affected_package

    # Etkilenen paket adını boş olmayacak şekilde doğrular.
    @affected_package.setter
    def affected_package(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise VulnerabilityValidationError("Etkilenen paket adı boş olamaz.")
        self._affected_package = value.strip()

    # Yazılım zafiyeti için yama önerisi döndürür.
    def get_remediation_plan(self) -> str:
        return f"{self.affected_package} paketini {self.cve_id} güvenlik yaması ile güncelleyin."

    # Önem puanına göre tahmini düzeltme süresini saat cinsinden döndürür.
    def estimate_fix_effort(self) -> int:
        if self.severity_score >= 8.0:
            return 6
        if self.severity_score >= 5.0:
            return 4
        return 2

    # Yazılım zafiyeti için öncelik indeksini hesaplar.
    def calculate_priority_index(self) -> float:
        return round(self.severity_score * 1.25, 2)

    # Yazılım zafiyetinin metin çıktısını döndürür.
    def __str__(self) -> str:
        return f"{super().__str__()} | {self.cve_id} ({self.affected_package})"


# Sistem veya servis yapılandırma hatalarından doğan zafiyetleri temsil eder.
class ConfigurationVulnerability(VulnerabilityBase):
    # Yapılandırma zafiyeti niteliklerini doğrular ve başlatır.
    def __init__(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        service_name: str,
        misconfig_detail: str,
        status: str = "open",
    ):
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.service_name = service_name
        self.misconfig_detail = misconfig_detail

    # Hatalı yapılandırılan servis adını döndürür.
    @property
    def service_name(self) -> str:
        return self._service_name

    # Servis adını boş olmayacak şekilde doğrular ve atar.
    @service_name.setter
    def service_name(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise VulnerabilityValidationError("Servis adı boş olamaz.")
        self._service_name = value.strip()

    # Yapılandırma hatası detayını döndürür.
    @property
    def misconfig_detail(self) -> str:
        return self._misconfig_detail

    # Yapılandırma hatası detayını doğrular ve atar.
    @misconfig_detail.setter
    def misconfig_detail(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise VulnerabilityValidationError("Yapılandırma hatası açıklaması boş olamaz.")
        self._misconfig_detail = value.strip()

    # Yapılandırma zafiyeti için düzeltme planını döndürür.
    def get_remediation_plan(self) -> str:
        return f"{self.service_name} servisindeki '{self.misconfig_detail}' ayarını güvenli hale getirin."

    # Yapılandırma düzeltmesi için tahmini saat süresini döndürür.
    def estimate_fix_effort(self) -> int:
        if self.severity_score >= 7.5:
            return 4
        return 2

    # Yapılandırma zafiyeti için öncelik indeksini hesaplar.
    def calculate_priority_index(self) -> float:
        return round(self.severity_score * 1.1, 2)

    # Yapılandırma zafiyetinin metin çıktısını döndürür.
    def __str__(self) -> str:
        return f"{super().__str__()} | Servis: {self.service_name}"


# Zayıf parola veya kimlik doğrulama politikası zafiyetlerini temsil eder.
class WeakPasswordVulnerability(VulnerabilityBase):
    VALID_ACCOUNT_TYPES = ("admin", "user", "service")

    # Parola zafiyeti niteliklerini doğrular ve başlatır.
    def __init__(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        account_type: str,
        policy_issue: str,
        status: str = "open",
    ):
        super().__init__(vuln_id, asset_id, title, severity_score, due_date, status)
        self.account_type = account_type
        self.policy_issue = policy_issue

    # Etkilenen hesap türünü döndürür.
    @property
    def account_type(self) -> str:
        return self._account_type

    # Hesap türünü izin verilen değerlere göre doğrular.
    @account_type.setter
    def account_type(self, value: str) -> None:
        if value not in self.VALID_ACCOUNT_TYPES:
            raise VulnerabilityValidationError(f"Geçersiz hesap türü: {value}")
        self._account_type = value

    # Parola politikası sorununu döndürür.
    @property
    def policy_issue(self) -> str:
        return self._policy_issue

    # Parola politikası sorununu boş olmayacak şekilde doğrular.
    @policy_issue.setter
    def policy_issue(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise VulnerabilityValidationError("Politika sorunu açıklaması boş olamaz.")
        self._policy_issue = value.strip()

    # Parola zafiyeti için aksiyon planını döndürür.
    def get_remediation_plan(self) -> str:
        return f"{self.account_type} hesapları için parola politikasını güncelleyin ({self.policy_issue})."

    # Hesap türüne göre tahmini düzeltme süresini döndürür.
    def estimate_fix_effort(self) -> int:
        if self.account_type == "admin":
            return 3
        return 1

    # Admin hesaplarına ek ağırlık vererek öncelik indeksini hesaplar.
    def calculate_priority_index(self) -> float:
        bonus = 1.5 if self.account_type == "admin" else 0.5
        return round(self.severity_score + bonus, 2)

    # Parola zafiyetinin metin çıktısını döndürür.
    def __str__(self) -> str:
        return f"{super().__str__()} | Hesap: {self.account_type}"