import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Type, Union
from app.modules.module_1.base import AssetBase
from app.modules.module_1.exceptions import (
    AssetNotFoundError,
    AssetValidationError,
    DuplicateAssetError,
)
from app.modules.module_1.implementations import (
    NetworkDeviceAsset,
    ServerAsset,
    WorkstationAsset,
)


# Bilişim varlıklarını bellekte tutan, filtreleyen ve JSON ile kalıcı kılan depo sınıfıdır.
class AssetRepository:
    ASSET_TYPE_MAP: Dict[str, Type[AssetBase]] = {
        "ServerAsset": ServerAsset,
        "WorkstationAsset": WorkstationAsset,
        "NetworkDeviceAsset": NetworkDeviceAsset,
    }

    # Boş varlık deposunu başlatır.
    def __init__(self) -> None:
        self._assets: Dict[str, AssetBase] = {}

    # Depoya yeni bir varlık ekler; aynı kimlik varsa hata fırlatır.
    def add(self, asset: AssetBase) -> None:
        if not isinstance(asset, AssetBase):
            raise AssetValidationError("Depoya yalnızca AssetBase türevi nesneler eklenebilir.")
        if asset.asset_id in self._assets:
            raise DuplicateAssetError(f"Bu kimliğe sahip varlık zaten kayıtlı: {asset.asset_id}")
        self._assets[asset.asset_id] = asset

    # Kimliği verilen varlığı depodan siler ve silinen nesneyi döndürür.
    def remove(self, asset_id: str) -> AssetBase:
        normalized_id = self._normalize_id(asset_id)
        if normalized_id not in self._assets:
            raise AssetNotFoundError(f"Silinecek varlık bulunamadı: {normalized_id}")
        return self._assets.pop(normalized_id)

    # Mevcut bir varlık kaydını aynı kimlik üzerinden günceller.
    def update(self, asset: AssetBase) -> None:
        if not isinstance(asset, AssetBase):
            raise AssetValidationError("Güncelleme için geçerli bir AssetBase nesnesi gerekir.")
        if asset.asset_id not in self._assets:
            raise AssetNotFoundError(f"Güncellenecek varlık bulunamadı: {asset.asset_id}")
        self._assets[asset.asset_id] = asset

    # Kimliğe göre varlığı döndürür; bulunamazsa hata fırlatır.
    def get_by_id(self, asset_id: str) -> AssetBase:
        normalized_id = self._normalize_id(asset_id)
        if normalized_id not in self._assets:
            raise AssetNotFoundError(f"Varlık bulunamadı: {normalized_id}")
        return self._assets[normalized_id]

    # Kimliğe göre varlığı arar; yoksa None döndürür.
    def find_by_id(self, asset_id: str) -> Optional[AssetBase]:
        if not isinstance(asset_id, str) or not asset_id.strip():
            return None
        return self._assets.get(asset_id.strip())

    # IP adresine göre eşleşen ilk varlığı döndürür.
    def find_by_ip(self, ip_address: str) -> Optional[AssetBase]:
        if not isinstance(ip_address, str) or not ip_address.strip():
            return None
        target_ip = ip_address.strip()
        for asset in self._assets.values():
            if asset.ip_address == target_ip:
                return asset
        return None

    # Depodaki tüm varlıkları yeni bir liste olarak döndürür.
    def list_all(self) -> List[AssetBase]:
        return list(self._assets.values())

    # Verilen kritiklik düzeyine sahip varlıkları listeler.
    def filter_by_criticality(self, criticality: str) -> List[AssetBase]:
        if criticality not in AssetBase.VALID_CRITICALITIES:
            raise AssetValidationError(f"Geçersiz kritiklik filtresi: {criticality}")
        return [asset for asset in self._assets.values() if asset.criticality == criticality]

    # Verilen duruma sahip varlıkları listeler.
    def filter_by_status(self, status: str) -> List[AssetBase]:
        if status not in AssetBase.VALID_STATUSES:
            raise AssetValidationError(f"Geçersiz durum filtresi: {status}")
        return [asset for asset in self._assets.values() if asset.status == status]

    # Sorumlu birime göre büyük-küçük harf duyarsız filtreleme yapar.
    def filter_by_owner_unit(self, owner_unit: str) -> List[AssetBase]:
        if not isinstance(owner_unit, str) or not owner_unit.strip():
            raise AssetValidationError("Birim filtresi boş olamaz.")
        target = owner_unit.strip().lower()
        return [asset for asset in self._assets.values() if asset.owner_unit.lower() == target]

    # Sınıf veya sınıf adına göre belirli türdeki varlıkları listeler.
    def filter_by_type(self, asset_type: Union[str, Type[AssetBase]]) -> List[AssetBase]:
        if isinstance(asset_type, str):
            target_cls = self.ASSET_TYPE_MAP.get(asset_type)
            if target_cls is None:
                raise AssetValidationError(f"Bilinmeyen varlık türü: {asset_type}")
        elif isinstance(asset_type, type) and issubclass(asset_type, AssetBase):
            target_cls = asset_type
        else:
            raise AssetValidationError("Varlık türü sınıf veya geçerli tür adı olmalıdır.")
        return [asset for asset in self._assets.values() if isinstance(asset, target_cls)]

    # Varlık adında aranan anahtar kelime geçen kayıtları döndürür.
    def search_by_name(self, keyword: str) -> List[AssetBase]:
        if not isinstance(keyword, str) or not keyword.strip():
            raise AssetValidationError("Arama anahtar kelimesi boş olamaz.")
        term = keyword.strip().lower()
        return [asset for asset in self._assets.values() if term in asset.name.lower()]

    # Belirtilen eşik ve üzeri risk puanına sahip varlıkları yüksekten düşüğe sıralar.
    def get_high_risk_assets(self, min_score: float = 7.0) -> List[AssetBase]:
        if isinstance(min_score, bool) or not isinstance(min_score, (int, float)) or not (0.0 <= min_score <= 10.0):
            raise AssetValidationError("Risk eşiği 0 ile 10 arasında sayısal bir değer olmalıdır.")
        matched = [asset for asset in self._assets.values() if asset.calculate_risk_score() >= min_score]
        return sorted(matched, key=lambda item: item.calculate_risk_score(), reverse=True)

    # Durum bazında varlık sayılarını sözlük olarak döndürür.
    def count_by_status(self) -> Dict[str, int]:
        counts = {status: 0 for status in AssetBase.VALID_STATUSES}
        for asset in self._assets.values():
            counts[asset.status] += 1
        return counts

    # Kritiklik düzeyine göre varlık sayılarını sözlük olarak döndürür.
    def count_by_criticality(self) -> Dict[str, int]:
        counts = {level: 0 for level in AssetBase.VALID_CRITICALITIES}
        for asset in self._assets.values():
            counts[asset.criticality] += 1
        return counts

    # Depodaki tüm kayıtları temizler.
    def clear(self) -> None:
        self._assets.clear()

    # Tüm varlıkları belirtilen JSON dosyasına UTF-8 biçiminde kaydeder.
    def save_to_json(self, file_path: Union[str, Path]) -> int:
        path = Path(file_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = [asset.to_dict() for asset in self._assets.values()]
        with path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
        return len(payload)

    # Belirtilen JSON dosyasından varlıkları okuyup uygun alt sınıflarla depoya yükler.
    def load_from_json(self, file_path: Union[str, Path], clear_existing: bool = True) -> int:
        path = Path(file_path)
        if not path.exists():
            raise AssetNotFoundError(f"JSON dosyası bulunamadı: {path}")
        try:
            with path.open("r", encoding="utf-8") as handle:
                raw_items = json.load(handle)
        except json.JSONDecodeError as exc:
            raise AssetValidationError(f"Geçersiz JSON biçimi: {exc}") from exc
        if not isinstance(raw_items, list):
            raise AssetValidationError("JSON içeriği varlık listesi olmalıdır.")

        loaded_assets: List[AssetBase] = []
        seen_ids = set()
        for item in raw_items:
            asset = self._deserialize_asset(item)
            if asset.asset_id in seen_ids:
                raise DuplicateAssetError(f"JSON içinde mükerrer varlık kimliği: {asset.asset_id}")
            seen_ids.add(asset.asset_id)
            loaded_assets.append(asset)

        if clear_existing:
            self._assets.clear()
        for asset in loaded_assets:
            self.add(asset)
        return len(loaded_assets)

    # Sözlük verisindeki tür adına göre ilgili varlık alt sınıfını oluşturur.
    @classmethod
    def _deserialize_asset(cls, data: Any) -> AssetBase:
        if not isinstance(data, dict):
            raise AssetValidationError("Her varlık kaydı sözlük tipinde olmalıdır.")
        type_name = data.get("type")
        asset_cls = cls.ASSET_TYPE_MAP.get(type_name)
        if asset_cls is None:
            raise AssetValidationError(f"Desteklenmeyen varlık türü: {type_name}")
        return asset_cls.from_dict(data)

    # Varlık kimliğinin boş olmayan metin olduğunu doğrular.
    @staticmethod
    def _normalize_id(asset_id: Any) -> str:
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise AssetValidationError("Varlık kimliği boş olamaz.")
        return asset_id.strip()

    # Depodaki toplam varlık sayısını döndürür.
    def __len__(self) -> int:
        return len(self._assets)

    # Verilen kimlik veya varlık nesnesinin depoda bulunup bulunmadığını denetler.
    def __contains__(self, item: object) -> bool:
        if isinstance(item, AssetBase):
            return item.asset_id in self._assets
        if isinstance(item, str):
            return item.strip() in self._assets
        return False

    # Depodaki varlıklar üzerinde yineleme sağlar.
    def __iter__(self) -> Iterator[AssetBase]:
        return iter(self._assets.values())

    # Deponun teknik özet gösterimini döndürür.
    def __repr__(self) -> str:
        return f"AssetRepository(count={len(self._assets)})"