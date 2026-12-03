from abc import ABC, abstractmethod
import ipaddress
from app.modules.module_1.exceptions import AssetValidationError, InvalidAssetStateError


# Tüm bilişim varlıkları için soyut temel sınıfı tanımlar.
class AssetBase(ABC):
    VALID_CRITICALITIES = ("low", "medium", "high")
    VALID_STATUSES = ("active", "isolated", "retired")
    CRITICALITY_WEIGHTS = {"low": 1.0, "medium": 2.0, "high": 3.0}

    # Varlık temel niteliklerini doğrular ve başlatır.
    def __init__(self, asset_id: str, name: str, ip_address: str, owner_unit: str, criticality: str = "medium", status: str = "active"):
        self.asset_id = asset_id
        self.name = name
        self.ip_address = ip_address
        self.owner_unit = owner_unit
        self.criticality = criticality
        self.status = status

    # Varlık kimliğini döndürür.
    @property
    def asset_id(self) -> str:
        return self._asset_id

    # Varlık kimliğini boş olmayacak şekilde doğrular ve atar.
    @asset_id.setter
    def asset_id(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Varlık kimliği boş olamaz.")
        self._asset_id = value.strip()

    # Varlık adını döndürür.
    @property
    def name(self) -> str:
        return self._name

    # Varlık adını doğrular ve atar.
    @name.setter
    def name(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Varlık adı boş olamaz.")
        self._name = value.strip()

    # IP adresini döndürür.
    @property
    def ip_address(self) -> str:
        return self._ip_address

    # IP adresini geçerli IPv4/IPv6 biçimine göre doğrular ve atar.
    @ip_address.setter
    def ip_address(self, value: str) -> None:
        if not self.is_valid_ip(value):
            raise AssetValidationError(f"Geçersiz IP adresi: {value}")
        self._ip_address = value.strip()

    # Sorumlu birimi döndürür.
    @property
    def owner_unit(self) -> str:
        return self._owner_unit

    # Sorumlu birimi doğrular ve atar.
    @owner_unit.setter
    def owner_unit(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Sorumlu birim boş olamaz.")
        self._owner_unit = value.strip()

    # Kritiklik düzeyini döndürür.
    @property
    def criticality(self) -> str:
        return self._criticality

    # Kritiklik düzeyini izin verilen değerlere göre doğrular.
    @criticality.setter
    def criticality(self, value: str) -> None:
        if value not in self.VALID_CRITICALITIES:
            raise AssetValidationError(f"Geçersiz kritiklik düzeyi: {value}")
        self._criticality = value

    # Varlık durumunu döndürür.
    @property
    def status(self) -> str:
        return self._status

    # Varlık durumunu izin verilen değerlere göre doğrular.
    @status.setter
    def status(self, value: str) -> None:
        if value not in self.VALID_STATUSES:
            raise AssetValidationError(f"Geçersiz varlık durumu: {value}")
        self._status = value

    # Varlığın türüne özgü risk puanını hesaplar.
    @abstractmethod
    def calculate_risk_score(self) -> float:
        pass

    # Varlığın teknik özet bilgisini döndürür.
    @abstractmethod
    def get_asset_summary(self) -> str:
        pass

    # Varlığı ağdan izole duruma geçirir.
    def isolate(self) -> None:
        if self._status == "retired":
            raise InvalidAssetStateError("Emekli edilmiş varlık izole edilemez.")
        self._status = "isolated"

    # İzole edilmiş varlığı tekrar aktif duruma alır.
    def restore(self) -> None:
        if self._status != "isolated":
            raise InvalidAssetStateError("Yalnızca izole varlıklar geri alınabilir.")
        self._status = "active"

    # Verilen metnin geçerli bir IP adresi olup olmadığını denetler.
    @staticmethod
    def is_valid_ip(ip_str: str) -> bool:
        if not isinstance(ip_str, str):
            return False
        try:
            ipaddress.ip_address(ip_str.strip())
            return True
        except ValueError:
            return False

    # Kritiklik düzeyinin sayısal ağırlık katsayısını döndürür.
    @staticmethod
    def get_criticality_weight(criticality: str) -> float:
        if criticality not in AssetBase.CRITICALITY_WEIGHTS:
            raise AssetValidationError(f"Geçersiz kritiklik: {criticality}")
        return AssetBase.CRITICALITY_WEIGHTS[criticality]

    # Sözlük verisinden sınıf örneği üretir.
    @classmethod
    def from_dict(cls, data: dict):
        return cls(**data)

    # Sınıfın desteklediği geçerli durum listesini döndürür.
    @classmethod
    def supported_statuses(cls) -> tuple:
        return cls.VALID_STATUSES

    # Varlığın okunabilir metin gösterimini döndürür.
    def __str__(self) -> str:
        return f"[{self.asset_id}] {self.name} ({self.ip_address}) - {self.criticality}/{self.status}"

    # İki varlığın aynı kimliğe sahip olup olmadığını karşılaştırır.
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AssetBase):
            return False
        return self.asset_id == other.asset_id
