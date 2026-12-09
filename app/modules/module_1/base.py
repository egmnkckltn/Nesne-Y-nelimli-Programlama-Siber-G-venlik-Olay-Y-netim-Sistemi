from abc import ABC, abstractmethod
from datetime import datetime
import ipaddress
from typing import Any, Dict, List, Tuple
from app.modules.module_1.exceptions import AssetValidationError, InvalidAssetStateError


# Tüm bilişim varlıklarının ortak özellik ve davranışlarını tanımlayan soyut temel sınıftır.
class AssetBase(ABC):
    VALID_CRITICALITIES: Tuple[str, ...] = ("low", "medium", "high")
    VALID_STATUSES: Tuple[str, ...] = ("active", "isolated", "retired")
    CRITICALITY_WEIGHTS: Dict[str, float] = {"low": 1.0, "medium": 2.0, "high": 3.0}
    ALLOWED_STATUS_TRANSITIONS: Dict[str, Tuple[str, ...]] = {
        "active": ("isolated", "retired"),
        "isolated": ("active", "retired"),
        "retired": (),
    }

    # Varlığın temel niteliklerini doğrular ve geçmiş kaydını başlatır.
    def __init__(
        self,
        asset_id: str,
        name: str,
        ip_address: str,
        owner_unit: str,
        criticality: str,
        status: str = "active",
    ) -> None:
        self._status: str = ""
        self._history: List[str] = []
        self.asset_id = asset_id
        self.name = name
        self.ip_address = ip_address
        self.owner_unit = owner_unit
        self.criticality = criticality
        self.status = status
        self._record_event(f"Varlık oluşturuldu (durum={self._status}, kritiklik={self._criticality})")

    # Varlık kimliğini döndürür.
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Varlık kimliğini boş metin olmayacak biçimde doğrular.
    @asset_id.setter
    def asset_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Varlık kimliği boş olamaz.")
        self._asset_id = value.strip()

    # Varlık adını döndürür.
    @property
    def name(self) -> str:
        return self._name

    # Varlık adını boş metin olmayacak biçimde doğrular.
    @name.setter
    def name(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Varlık adı boş olamaz.")
        self._name = value.strip()

    # Varlığın IP adresini döndürür.
    @property
    def ip_address(self) -> str:
        return self._ip_address

    # IP adresini geçerli IPv4 veya IPv6 biçimine göre doğrular.
    @ip_address.setter
    def ip_address(self, value: str) -> None:
        if not self.is_valid_ip(value):
            raise AssetValidationError(f"Geçersiz IP adresi: {value}")
        self._ip_address = value.strip()

    # Varlıktan sorumlu birimi döndürür.
    @property
    def owner_unit(self) -> str:
        return self._owner_unit

    # Sorumlu birim adını boş olmayacak biçimde doğrular.
    @owner_unit.setter
    def owner_unit(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Sorumlu birim boş olamaz.")
        self._owner_unit = value.strip()

    # Varlığın kritiklik düzeyini döndürür.
    @property
    def criticality(self) -> str:
        return self._criticality

    # Kritiklik düzeyini izin verilen değerlere göre doğrular.
    @criticality.setter
    def criticality(self, value: str) -> None:
        if not isinstance(value, str) or value not in self.VALID_CRITICALITIES:
            raise AssetValidationError(f"Geçersiz kritiklik düzeyi: {value}")
        self._criticality = value

    # Varlığın mevcut durumunu döndürür.
    @property
    def status(self) -> str:
        return self._status

    # Varlık durumunu geçerlilik ve geçiş kurallarına göre günceller.
    @status.setter
    def status(self, value: str) -> None:
        if not isinstance(value, str) or value not in self.VALID_STATUSES:
            raise AssetValidationError(f"Geçersiz varlık durumu: {value}")
        if self._status and value != self._status:
            allowed = self.ALLOWED_STATUS_TRANSITIONS.get(self._status, ())
            if value not in allowed:
                raise InvalidAssetStateError(f"'{self._status}' durumundan '{value}' durumuna geçilemez.")
            old_status = self._status
            self._status = value
            self._record_event(f"Durum değişti: {old_status} -> {value}")
            return
        self._status = value

    # Varlığın türüne özgü risk puanını hesaplar.
    @abstractmethod
    def calculate_risk_score(self) -> float:
        pass

    # Varlığın türüne özgü teknik özet metnini döndürür.
    @abstractmethod
    def get_asset_summary(self) -> str:
        pass

    # Aktif durumdaki varlığı ağdan izole duruma alır.
    def isolate(self) -> None:
        if self._status == "isolated":
            raise InvalidAssetStateError("Varlık zaten izole durumda.")
        self.status = "isolated"

    # İzole edilmiş varlığı yeniden aktif duruma geçirir.
    def restore(self) -> None:
        if self._status != "isolated":
            raise InvalidAssetStateError("Yalnızca izole durumdaki varlıklar geri alınabilir.")
        self.status = "active"

    # Varlığı kalıcı olarak emekli durumuna alır.
    def retire(self) -> None:
        if self._status == "retired":
            raise InvalidAssetStateError("Varlık zaten emekli durumda.")
        self.status = "retired"

    # Varlığın yüksek kritiklik düzeyinde olup olmadığını döndürür.
    def is_critical(self) -> bool:
        return self._criticality == "high"

    # Varlık üzerinde yapılan değişiklik geçmişinin kopyasını döndürür.
    def get_history(self) -> List[str]:
        return list(self._history)

    # Varlığın temel alanlarını sözlük biçiminde dışa aktarır.
    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.__class__.__name__,
            "asset_id": self._asset_id,
            "name": self._name,
            "ip_address": self._ip_address,
            "owner_unit": self._owner_unit,
            "criticality": self._criticality,
            "status": self._status,
        }

    # Zaman damgalı iç değişiklik kaydı ekler.
    def _record_event(self, message: str) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._history.append(f"[{timestamp}] {message}")

    # Verilen metnin geçerli bir IPv4 veya IPv6 adresi olup olmadığını denetler.
    @staticmethod
    def is_valid_ip(ip_str: Any) -> bool:
        if not isinstance(ip_str, str) or not ip_str.strip():
            return False
        try:
            ipaddress.ip_address(ip_str.strip())
            return True
        except ValueError:
            return False

    # Kritiklik düzeyinin sayısal ağırlık katsayısını döndürür.
    @staticmethod
    def get_criticality_weight(criticality: str) -> float:
        if not isinstance(criticality, str) or criticality not in AssetBase.CRITICALITY_WEIGHTS:
            raise AssetValidationError(f"Geçersiz kritiklik düzeyi: {criticality}")
        return AssetBase.CRITICALITY_WEIGHTS[criticality]

    # Sözlük verisinden doğrulanmış varlık nesnesi oluşturur.
    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        if not isinstance(data, dict):
            raise AssetValidationError("Varlık verisi sözlük tipinde olmalıdır.")
        payload = {k: v for k, v in data.items() if k != "type"}
        try:
            return cls(**payload)
        except TypeError as exc:
            raise AssetValidationError(f"Eksik veya hatalı varlık alanı: {exc}") from exc

    # Desteklenen varlık durumlarını döndürür.
    @classmethod
    def supported_statuses(cls) -> Tuple[str, ...]:
        return cls.VALID_STATUSES

    # Desteklenen kritiklik düzeylerini döndürür.
    @classmethod
    def supported_criticalities(cls) -> Tuple[str, ...]:
        return cls.VALID_CRITICALITIES

    # Varlığın okunabilir metin gösterimini döndürür.
    def __str__(self) -> str:
        return f"[{self._asset_id}] {self._name} ({self._ip_address}) - {self._criticality}/{self._status}"

    # Hata ayıklama amaçlı teknik nesne gösterimini döndürür.
    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(asset_id={self._asset_id!r}, ip={self._ip_address!r}, status={self._status!r})"

    # İki varlığın aynı kimliğe sahip olup olmadığını karşılaştırır.
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AssetBase):
            return False
        return self._asset_id == other._asset_id

    # Varlıkları risk puanına göre küçükten büyüğe sıralamak için karşılaştırır.
    def __lt__(self, other: object) -> bool:
        if not isinstance(other, AssetBase):
            return NotImplemented
        return self.calculate_risk_score() < other.calculate_risk_score()