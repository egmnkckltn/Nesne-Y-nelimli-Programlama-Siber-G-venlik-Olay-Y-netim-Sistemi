from abc import ABC, abstractmethod
from datetime import date
from app.modules.module_2.exceptions import (
    InvalidVulnerabilityTransitionError,
    VulnerabilityValidationError,
)


# Tüm güvenlik zafiyetleri için soyut temel sınıfı tanımlar.
class VulnerabilityBase(ABC):
    VALID_STATUSES = ("open", "in_fix", "fixed", "accepted")
    ALLOWED_TRANSITIONS = {
        "open": ("in_fix", "accepted"),
        "in_fix": ("fixed", "open", "accepted"),
        "fixed": (),
        "accepted": ("open",),
    }

    # Zafiyet temel niteliklerini doğrular ve başlatır.
    def __init__(
        self,
        vuln_id: str,
        asset_id: str,
        title: str,
        severity_score: float,
        due_date: date,
        status: str = "open",
    ):
        self.vuln_id = vuln_id
        self.asset_id = asset_id
        self.title = title
        self.severity_score = severity_score
        self.due_date = due_date
        self.status = status
        self._notes: list[str] = []

    # Zafiyet kimliğini döndürür.
    @property
    def vuln_id(self) -> str:
        return self._vuln_id

    # Zafiyet kimliğini boş olmayacak şekilde doğrular ve atar.
    @vuln_id.setter
    def vuln_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise VulnerabilityValidationError("Zafiyet kimliği boş olamaz.")
        self._vuln_id = value.strip()

    # Bağlı varlık kimliğini döndürür.
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Bağlı varlık kimliğini boş olmayacak şekilde doğrular ve atar.
    @asset_id.setter
    def asset_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise VulnerabilityValidationError("Bağlı varlık kimliği boş olamaz.")
        self._asset_id = value.strip()

    # Zafiyet başlığını döndürür.
    @property
    def title(self) -> str:
        return self._title

    # Zafiyet başlığını en az 3 karakter olacak şekilde doğrular.
    @title.setter
    def title(self, value: str) -> None:
        if not isinstance(value, str) or len(value.strip()) < 3:
            raise VulnerabilityValidationError("Zafiyet başlığı en az 3 karakter olmalıdır.")
        self._title = value.strip()

    # Önem puanını döndürür.
    @property
    def severity_score(self) -> float:
        return self._severity_score

    # Önem puanını 0.0 ile 10.0 aralığında doğrular ve atar.
    @severity_score.setter
    def severity_score(self, value: float) -> None:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise VulnerabilityValidationError("Önem puanı sayısal bir değer olmalıdır.")
        numeric_score = float(value)
        if not (0.0 <= numeric_score <= 10.0):
            raise VulnerabilityValidationError("Önem puanı 0.0 ile 10.0 arasında olmalıdır.")
        self._severity_score = round(numeric_score, 2)

    # Son giderilme tarihini döndürür.
    @property
    def due_date(self) -> date:
        return self._due_date

    # Son giderilme tarihini date nesnesi olarak doğrular ve atar.
    @due_date.setter
    def due_date(self, value: date) -> None:
        if not self.is_valid_due_date(value):
            raise VulnerabilityValidationError("Son tarih geçerli bir date nesnesi olmalıdır.")
        self._due_date = value

    # Zafiyet durumunu döndürür.
    @property
    def status(self) -> str:
        return self._status

    # Zafiyet durumunu geçerli durum listesine göre doğrular.
    @status.setter
    def status(self, value: str) -> None:
        if value not in self.VALID_STATUSES:
            raise VulnerabilityValidationError(f"Geçersiz zafiyet durumu: {value}")
        self._status = value

    # Zafiyet türüne göre öncelikli aksiyon önerisini döndürür.
    @abstractmethod
    def get_remediation_plan(self) -> str:
        pass

    # Zafiyetin tahmini düzeltme efor puanını hesaplar.
    @abstractmethod
    def estimate_fix_effort(self) -> int:
        pass

    # Zafiyetin öncelik indeksini hesaplar.
    @abstractmethod
    def calculate_priority_index(self) -> float:
        pass

    # Zafiyet durumunu izin verilen geçiş kurallarına göre günceller.
    def transition_status(self, new_status: str) -> None:
        if new_status not in self.VALID_STATUSES:
            raise VulnerabilityValidationError(f"Geçersiz hedef durum: {new_status}")
        if new_status not in self.ALLOWED_TRANSITIONS[self._status]:
            raise InvalidVulnerabilityTransitionError(
                f"{self._status} durumundan {new_status} durumuna geçilemez."
            )
        self._status = new_status

    # Zafiyet kaydına teknik inceleme notu ekler.
    def add_note(self, note: str) -> None:
        if not isinstance(note, str) or not note.strip():
            raise VulnerabilityValidationError("Not metni boş olamaz.")
        self._notes.append(note.strip())

    # Zafiyete ait inceleme notlarının kopyasını döndürür.
    def get_notes(self) -> list[str]:
        return list(self._notes)

    # Zafiyetin son tarihinin geçip geçmediğini kontrol eder.
    def is_overdue(self, reference_date: date | None = None) -> bool:
        check_date = reference_date or date.today()
        return self._status in ("open", "in_fix") and self._due_date < check_date

    # Son giderilme tarihine kalan gün sayısını hesaplar.
    def days_until_due(self, reference_date: date | None = None) -> int:
        check_date = reference_date or date.today()
        return (self._due_date - check_date).days

    # Zafiyetin kritik seviyede olup olmadığını döndürür.
    def is_critical(self) -> bool:
        return self._severity_score >= 9.0

    # Önem puanına göre metinsel seviye karşılığını döndürür.
    @staticmethod
    def classify_severity(score: float) -> str:
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise VulnerabilityValidationError("Puan sayısal bir değer olmalıdır.")
        if not (0.0 <= float(score) <= 10.0):
            raise VulnerabilityValidationError("Puan 0.0 ile 10.0 aralığında olmalıdır.")
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        return "low"

    # Verilen değerin geçerli bir date nesnesi olup olmadığını kontrol eder.
    @staticmethod
    def is_valid_due_date(target_date: object) -> bool:
        return isinstance(target_date, date)

    # Sözlük verisinden ilgili alt sınıf örneğini üretir.
    @classmethod
    def from_dict(cls, data: dict):
        payload = dict(data)
        if isinstance(payload.get("due_date"), str):
            payload["due_date"] = date.fromisoformat(payload["due_date"])
        return cls(**payload)

    # Sınıfın desteklediği zafiyet durumlarını döndürür.
    @classmethod
    def supported_statuses(cls) -> tuple:
        return cls.VALID_STATUSES

    # Zafiyetin okunabilir metin gösterimini döndürür.
    def __str__(self) -> str:
        return f"[{self._vuln_id}] {self._title} (Varlık: {self._asset_id}, Puan: {self._severity_score}) - {self._status}"

    # Zafiyetin geliştirici hata ayıklama gösterimini döndürür.
    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(vuln_id={self._vuln_id!r}, "
            f"asset_id={self._asset_id!r}, severity_score={self._severity_score!r})"
        )

    # İki zafiyetin aynı kimliğe sahip olup olmadığını karşılaştırır.
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, VulnerabilityBase):
            return False
        return self._vuln_id == other._vuln_id