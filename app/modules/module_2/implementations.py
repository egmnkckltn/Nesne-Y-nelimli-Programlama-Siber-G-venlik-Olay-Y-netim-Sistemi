from datetime import date
from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import (
    VulnerabilityLockedError,
    VulnerabilityValidationError,
)
from app.modules.module_2.repository import VulnerabilityRepository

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

    # Zafiyet iş kurallarını ve raporlama işlemlerini yöneten servis sınıfını tanımlar.
class VulnerabilityService:
    # Zafiyet deposunu ve varsa varlık deposunu başlatır.
    def __init__(self, repository: VulnerabilityRepository, asset_repository=None) -> None:
        if not isinstance(repository, VulnerabilityRepository):
            raise VulnerabilityValidationError("Geçerli bir VulnerabilityRepository nesnesi verilmelidir.")
        self._repository = repository
        self._asset_repository = asset_repository

    # Bağlı varlığın sistemde kayıtlı olup olmadığını doğrular.
    def _validate_asset_exists(self, asset_id: str) -> None:
        if self._asset_repository is None:
            return
        if hasattr(self._asset_repository, "exists"):
            if not self._asset_repository.exists(asset_id):
                raise VulnerabilityValidationError(f"Sistemde kayıtlı varlık bulunamadı: {asset_id}")
            return
        if hasattr(self._asset_repository, "get_by_id"):
            try:
                self._asset_repository.get_by_id(asset_id)
            except Exception as exc:
                raise VulnerabilityValidationError(f"Sistemde kayıtlı varlık bulunamadı: {asset_id}") from exc

    # Hazır bir zafiyet nesnesini varlık kontrolü yaparak kaydeder.
    def register_vulnerability(self, vulnerability: VulnerabilityBase) -> VulnerabilityBase:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise VulnerabilityValidationError("Geçersiz zafiyet nesnesi.")
        self._validate_asset_exists(vulnerability.asset_id)
        self._repository.add(vulnerability)
        return vulnerability

    # Yeni bir yazılım zafiyeti oluşturur ve depoya kaydeder.
    def create_software_vulnerability(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        cve_id: str,
        affected_package: str,
    ) -> SoftwareVulnerability:
        vuln = SoftwareVulnerability(
            vuln_id=vuln_id,
            asset_id=asset_id,
            title=title,
            severity_score=severity_score,
            due_date=due_date,
            cve_id=cve_id,
            affected_package=affected_package,
        )
        self.register_vulnerability(vuln)
        return vuln

    # Yeni bir yapılandırma zafiyeti oluşturur ve depoya kaydeder.
    def create_configuration_vulnerability(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        service_name: str,
        misconfig_detail: str,
    ) -> ConfigurationVulnerability:
        vuln = ConfigurationVulnerability(
            vuln_id=vuln_id,
            asset_id=asset_id,
            title=title,
            severity_score=severity_score,
            due_date=due_date,
            service_name=service_name,
            misconfig_detail=misconfig_detail,
        )
        self.register_vulnerability(vuln)
        return vuln

    # Yeni bir zayıf parola zafiyeti oluşturur ve depoya kaydeder.
    def create_weak_password_vulnerability(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        account_type: str,
        policy_issue: str,
    ) -> WeakPasswordVulnerability:
        vuln = WeakPasswordVulnerability(
            vuln_id=vuln_id,
            asset_id=asset_id,
            title=title,
            severity_score=severity_score,
            due_date=due_date,
            account_type=account_type,
            policy_issue=policy_issue,
        )
        self.register_vulnerability(vuln)
        return vuln

    # Zafiyetin durumunu iş kurallarına uygun şekilde günceller.
    def change_status(self, vuln_id: str, new_status: str) -> VulnerabilityBase:
        vuln = self._repository.get_by_id(vuln_id)
        if vuln.status == "fixed":
            raise VulnerabilityLockedError(f"Giderilmiş zafiyet değiştirilemez: {vuln_id}")
        vuln.transition_status(new_status)
        self._repository.update(vuln)
        return vuln

    # Açık bir zafiyetin önem puanını günceller.
    def update_severity(self, vuln_id: str, new_score: float) -> VulnerabilityBase:
        vuln = self._repository.get_by_id(vuln_id)
        if vuln.status == "fixed":
            raise VulnerabilityLockedError(f"Giderilmiş zafiyetin puanı değiştirilemez: {vuln_id}")
        vuln.severity_score = new_score
        self._repository.update(vuln)
        return vuln

    # Belirtilen zafiyete teknik inceleme notu ekler.
    def add_note_to_vulnerability(self, vuln_id: str, note: str) -> None:
        vuln = self._repository.get_by_id(vuln_id)
        vuln.add_note(note)
        self._repository.update(vuln)

    # Kimliği verilen zafiyeti sistemden siler.
    def remove_vulnerability(self, vuln_id: str) -> None:
        self._repository.delete(vuln_id)

    # Kimliği verilen zafiyet kaydını getirir.
    def get_vulnerability(self, vuln_id: str) -> VulnerabilityBase:
        return self._repository.get_by_id(vuln_id)

    # Belirli bir varlığa ait tüm zafiyetleri listeler.
    def get_asset_vulnerabilities(self, asset_id: str) -> list[VulnerabilityBase]:
        return self._repository.filter_by_asset(asset_id)

    # Son giderilme tarihi geçmiş açık zafiyetleri döndürür.
    def get_overdue_vulnerabilities(self, reference_date: date | None = None) -> list[VulnerabilityBase]:
        return self._repository.filter_overdue(reference_date)

    # Öncelik indeksine göre en kritik zafiyetleri sıralı döndürür.
    def get_top_critical_vulnerabilities(self, limit: int = 5) -> list[VulnerabilityBase]:
        if limit <= 0:
            raise VulnerabilityValidationError("Listeleme limiti 0'dan büyük olmalıdır.")
        active_items = [item for item in self._repository.list_all() if item.status in ("open", "in_fix")]
        sorted_items = sorted(active_items, key=lambda item: item.calculate_priority_index(), reverse=True)
        return sorted_items[:limit]

    # Açık zafiyetlerin toplam tahmini düzeltme süresini saat olarak hesaplar.
    def calculate_total_fix_effort(self, asset_id: str | None = None) -> int:
        items = self._repository.filter_by_asset(asset_id) if asset_id else self._repository.list_all()
        return sum(item.estimate_fix_effort() for item in items if item.status in ("open", "in_fix"))

    # Tüm zafiyetler için çok biçimli düzeltme önerisi raporu üretir.
    def generate_remediation_report(self, asset_id: str | None = None) -> list[str]:
        items = self._repository.filter_by_asset(asset_id) if asset_id else self._repository.list_all()
        report_lines = []
        for item in items:
            line = (
                f"[{item.vuln_id}] Öncelik: {item.calculate_priority_index()} | "
                f"Süre: {item.estimate_fix_effort()}s | Plan: {item.get_remediation_plan()}"
            )
            report_lines.append(line)
        return report_lines

    # Zafiyetlerin durum bazlı sayısal dağılımını döndürür.
    def get_status_summary(self) -> dict[str, int]:
        summary = {status: 0 for status in VulnerabilityBase.VALID_STATUSES}
        for item in self._repository.list_all():
            summary[item.status] += 1
        return summary

    # Zafiyetlerin önem derecesine göre sayısal dağılımını döndürür.
    def get_severity_distribution(self) -> dict[str, int]:
        distribution = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in self._repository.list_all():
            level = VulnerabilityBase.classify_severity(item.severity_score)
            distribution[level] += 1
        return distribution