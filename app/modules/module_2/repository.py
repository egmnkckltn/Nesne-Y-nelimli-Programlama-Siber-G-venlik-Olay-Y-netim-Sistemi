from datetime import date
from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import (
    DuplicateVulnerabilityError,
    VulnerabilityNotFoundError,
    VulnerabilityValidationError,
)


# Zafiyet kayıtlarını bellekte saklayan ve sorgulayan depo sınıfını tanımlar.
class VulnerabilityRepository:
    # Boş zafiyet kayıt sözlüğünü başlatır.
    def __init__(self) -> None:
        self._items: dict[str, VulnerabilityBase] = {}

    # Depoya yeni bir zafiyet kaydı ekler.
    def add(self, vulnerability: VulnerabilityBase) -> None:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise VulnerabilityValidationError("Sadece VulnerabilityBase nesneleri eklenebilir.")
        if vulnerability.vuln_id in self._items:
            raise DuplicateVulnerabilityError(f"Zafiyet zaten kayıtlı: {vulnerability.vuln_id}")
        self._items[vulnerability.vuln_id] = vulnerability

    # Mevcut bir zafiyet kaydını günceller.
    def update(self, vulnerability: VulnerabilityBase) -> None:
        if not isinstance(vulnerability, VulnerabilityBase):
            raise VulnerabilityValidationError("Geçersiz zafiyet nesnesi.")
        if vulnerability.vuln_id not in self._items:
            raise VulnerabilityNotFoundError(f"Güncellenecek zafiyet bulunamadı: {vulnerability.vuln_id}")
        self._items[vulnerability.vuln_id] = vulnerability

    # Verilen kimliğe sahip zafiyeti depodan siler.
    def delete(self, vuln_id: str) -> None:
        if vuln_id not in self._items:
            raise VulnerabilityNotFoundError(f"Silinecek zafiyet bulunamadı: {vuln_id}")
        del self._items[vuln_id]

    # Kimlik numarasına göre zafiyet kaydını getirir.
    def get_by_id(self, vuln_id: str) -> VulnerabilityBase:
        if vuln_id not in self._items:
            raise VulnerabilityNotFoundError(f"Zafiyet bulunamadı: {vuln_id}")
        return self._items[vuln_id]

    # Verilen kimliğe sahip zafiyetin depoda olup olmadığını döndürür.
    def exists(self, vuln_id: str) -> bool:
        return vuln_id in self._items

    # Kayıtlı tüm zafiyetlerin listesini döndürür.
    def list_all(self) -> list[VulnerabilityBase]:
        return list(self._items.values())

    # Belirli bir varlığa ait zafiyetleri filtreler.
    def filter_by_asset(self, asset_id: str) -> list[VulnerabilityBase]:
        return [item for item in self._items.values() if item.asset_id == asset_id]

    # Belirli bir duruma sahip zafiyetleri filtreler.
    def filter_by_status(self, status: str) -> list[VulnerabilityBase]:
        if status not in VulnerabilityBase.VALID_STATUSES:
            raise VulnerabilityValidationError(f"Geçersiz durum filtresi: {status}")
        return [item for item in self._items.values() if item.status == status]

    # Verilen alt sınır ve üzerindeki önem puanına sahip zafiyetleri getirir.
    def filter_by_min_severity(self, min_score: float) -> list[VulnerabilityBase]:
        if isinstance(min_score, bool) or not isinstance(min_score, (int, float)):
            raise VulnerabilityValidationError("Minimum puan sayısal olmalıdır.")
        return [item for item in self._items.values() if item.severity_score >= float(min_score)]

    # Belirtilen puan aralığındaki zafiyetleri listeler.
    def filter_by_severity_range(self, min_score: float, max_score: float) -> list[VulnerabilityBase]:
        if isinstance(min_score, bool) or isinstance(max_score, bool):
            raise VulnerabilityValidationError("Puan sınırları sayısal olmalıdır.")
        if not isinstance(min_score, (int, float)) or not isinstance(max_score, (int, float)):
            raise VulnerabilityValidationError("Puan sınırları sayısal olmalıdır.")
        if float(min_score) > float(max_score):
            raise VulnerabilityValidationError("Alt puan üst puandan büyük olamaz.")
        return [
            item
            for item in self._items.values()
            if float(min_score) <= item.severity_score <= float(max_score)
        ]

    # Kritik önem derecesindeki zafiyetleri filtreler.
    def filter_critical(self) -> list[VulnerabilityBase]:
        return [item for item in self._items.values() if item.is_critical()]

    # Son giderilme tarihi geçmiş açık zafiyetleri listeler.
    def filter_overdue(self, reference_date: date | None = None) -> list[VulnerabilityBase]:
        return [item for item in self._items.values() if item.is_overdue(reference_date)]

    # Depodaki toplam zafiyet sayısını döndürür.
    def count(self) -> int:
        return len(self._items)

    # Depodaki tüm zafiyet kayıtlarını temizler.
    def clear(self) -> None:
        self._items.clear()

    # Depodaki kayıt sayısını len() fonksiyonu ile döndürür.
    def __len__(self) -> int:
        return len(self._items)

    # Verilen zafiyet kimliğinin depoda olup olmadığını kontrol eder.
    def __contains__(self, vuln_id: object) -> bool:
        return isinstance(vuln_id, str) and vuln_id in self._items