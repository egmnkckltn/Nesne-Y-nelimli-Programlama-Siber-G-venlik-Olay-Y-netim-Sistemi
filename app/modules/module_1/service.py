from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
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
from app.modules.module_1.repository import AssetRepository


# Varlık envanteri üzerinde iş kuralları, risk analizi ve durum yönetimini yürüten servis sınıfıdır.
class AssetService:
    NON_UPDATABLE_FIELDS: Tuple[str, ...] = ("asset_id", "status")

    # Servisi verilen depo ile başlatır; depo verilmezse yeni bir depo oluşturur.
    def __init__(self, repository: Optional[AssetRepository] = None) -> None:
        if repository is not None and not isinstance(repository, AssetRepository):
            raise AssetValidationError("Servis yalnızca AssetRepository örneği ile başlatılabilir.")
        self._repository: AssetRepository = repository if repository is not None else AssetRepository()
        self._audit_log: List[str] = []

    # Servisin bağlı olduğu depo nesnesini döndürür.
    @property
    def repository(self) -> AssetRepository:
        return self._repository

    # Hazır bir varlık nesnesini IP benzersizliği denetimiyle envantere kaydeder.
    def register_asset(self, asset: AssetBase) -> AssetBase:
        if not isinstance(asset, AssetBase):
            raise AssetValidationError("Kayıt için geçerli bir AssetBase nesnesi gerekir.")
        self._ensure_unique_ip(asset.ip_address)
        self._repository.add(asset)
        self._add_audit(f"Varlık eklendi: {asset.asset_id} ({asset.__class__.__name__})")
        return asset

    # Yeni bir sunucu varlığı oluşturup envantere kaydeder.
    def register_server(
        self,
        asset_id: str,
        name: str,
        ip_address: str,
        owner_unit: str,
        criticality: str,
        operating_system: str,
        is_internet_facing: bool = False,
        open_ports: Optional[List[int]] = None,
        patch_level: str = "up_to_date",
        status: str = "active",
    ) -> ServerAsset:
        server = ServerAsset(
            asset_id=asset_id,
            name=name,
            ip_address=ip_address,
            owner_unit=owner_unit,
            criticality=criticality,
            operating_system=operating_system,
            is_internet_facing=is_internet_facing,
            open_ports=open_ports,
            patch_level=patch_level,
            status=status,
        )
        self.register_asset(server)
        return server

    # Yeni bir iş istasyonu varlığı oluşturup envantere kaydeder.
    def register_workstation(
        self,
        asset_id: str,
        name: str,
        ip_address: str,
        owner_unit: str,
        criticality: str,
        username: str,
        disk_encrypted: bool = True,
        antivirus_active: bool = True,
        user_role: str = "standard",
        status: str = "active",
    ) -> WorkstationAsset:
        workstation = WorkstationAsset(
            asset_id=asset_id,
            name=name,
            ip_address=ip_address,
            owner_unit=owner_unit,
            criticality=criticality,
            username=username,
            disk_encrypted=disk_encrypted,
            antivirus_active=antivirus_active,
            user_role=user_role,
            status=status,
        )
        self.register_asset(workstation)
        return workstation

    # Yeni bir ağ cihazı varlığı oluşturup envantere kaydeder.
    def register_network_device(
        self,
        asset_id: str,
        name: str,
        ip_address: str,
        owner_unit: str,
        criticality: str,
        port_count: int,
        device_type: str = "switch",
        active_ports: int = 0,
        firmware_version: str = "1.0.0",
        status: str = "active",
    ) -> NetworkDeviceAsset:
        device = NetworkDeviceAsset(
            asset_id=asset_id,
            name=name,
            ip_address=ip_address,
            owner_unit=owner_unit,
            criticality=criticality,
            port_count=port_count,
            device_type=device_type,
            active_ports=active_ports,
            firmware_version=firmware_version,
            status=status,
        )
        self.register_asset(device)
        return device

    # Kimliği verilen varlığın izin verilen alanlarını doğrulanmış setter'lar üzerinden günceller.
    def update_asset(self, asset_id: str, **updates: Any) -> AssetBase:
        if not updates:
            raise AssetValidationError("Güncelleme için en az bir alan belirtilmelidir.")
        asset = self._repository.get_by_id(asset_id)
        for field_name in updates:
            if field_name in self.NON_UPDATABLE_FIELDS:
                raise AssetValidationError(f"'{field_name}' alanı doğrudan güncellenemez.")
            prop = getattr(type(asset), field_name, None)
            if not isinstance(prop, property) or prop.fset is None:
                raise AssetValidationError(f"Güncellenemeyen veya geçersiz alan: {field_name}")

        if "ip_address" in updates:
            new_ip = updates["ip_address"]
            if not AssetBase.is_valid_ip(new_ip):
                raise AssetValidationError(f"Geçersiz IP adresi: {new_ip}")
            self._ensure_unique_ip(new_ip.strip(), exclude_asset_id=asset.asset_id)

        for field_name, value in updates.items():
            setattr(asset, field_name, value)
        self._repository.update(asset)
        changed_fields = ", ".join(sorted(updates.keys()))
        self._add_audit(f"Varlık güncellendi: {asset.asset_id} ({changed_fields})")
        return asset

    # Kimliği verilen varlığı envanterden kalıcı olarak siler.
    def remove_asset(self, asset_id: str) -> AssetBase:
        removed = self._repository.remove(asset_id)
        self._add_audit(f"Varlık silindi: {removed.asset_id}")
        return removed

    # Aktif durumdaki bir varlığı güvenlik gerekçesiyle izole duruma alır.
    def isolate_asset(self, asset_id: str, reason: str = "") -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        asset.isolate()
        self._repository.update(asset)
        note = f" - Sebep: {reason.strip()}" if isinstance(reason, str) and reason.strip() else ""
        self._add_audit(f"Varlık izole edildi: {asset.asset_id}{note}")
        return asset

    # İzole durumdaki bir varlığı yeniden aktif duruma geçirir.
    def restore_asset(self, asset_id: str, reason: str = "") -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        asset.restore()
        self._repository.update(asset)
        note = f" - Sebep: {reason.strip()}" if isinstance(reason, str) and reason.strip() else ""
        self._add_audit(f"Varlık geri alındı: {asset.asset_id}{note}")
        return asset

    # Varlığı kalıcı olarak emekli durumuna geçirir.
    def retire_asset(self, asset_id: str) -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        asset.retire()
        self._repository.update(asset)
        self._add_audit(f"Varlık emekliye ayrıldı: {asset.asset_id}")
        return asset

    # Kimliği verilen varlığı döndürür.
    def get_asset(self, asset_id: str) -> AssetBase:
        return self._repository.get_by_id(asset_id)

    # Envanterdeki tüm varlıkları listeler.
    def list_all_assets(self) -> List[AssetBase]:
        return self._repository.list_all()

    # Toplam varlık sayısını döndürür.
    def get_asset_count(self) -> int:
        return len(self._repository)

    # Belirtilen birime ait tüm varlıkları listeler.
    def list_by_unit(self, owner_unit: str) -> List[AssetBase]:
        return self._repository.filter_by_owner_unit(owner_unit)

    # Yüksek kritiklik düzeyindeki varlıkları listeler.
    def list_critical_assets(self, active_only: bool = False) -> List[AssetBase]:
        critical_assets = self._repository.filter_by_criticality("high")
        if active_only:
            return [asset for asset in critical_assets if asset.status == "active"]
        return critical_assets

    # İzole durumdaki varlıkları listeler.
    def list_isolated_assets(self) -> List[AssetBase]:
        return self._repository.filter_by_status("isolated")

    # Adında aranan ifade geçen varlıkları listeler.
    def search_assets(self, keyword: str) -> List[AssetBase]:
        return self._repository.search_by_name(keyword)

    # Tüm varlıkların risk puanlarını çok biçimli olarak hesaplayıp toplamını döndürür.
    def calculate_total_risk(self, include_retired: bool = False) -> float:
        total = 0.0
        for asset in self._repository:
            if not include_retired and asset.status == "retired":
                continue
            total += asset.calculate_risk_score()
        return round(total, 2)

    # Envanterin ortalama risk puanını çok biçimli risk hesaplamasıyla döndürür.
    def calculate_average_risk(self, include_retired: bool = False) -> float:
        assets = [
            asset for asset in self._repository
            if include_retired or asset.status != "retired"
        ]
        if not assets:
            return 0.0
        total = sum(asset.calculate_risk_score() for asset in assets)
        return round(total / len(assets), 2)

    # Tüm varlıkların teknik özetlerini çok biçimli get_asset_summary çağrısıyla üretir.
    def generate_inventory_summaries(self, status: Optional[str] = None) -> List[str]:
        if status is not None:
            assets = self._repository.filter_by_status(status)
        else:
            assets = self._repository.list_all()
        return [asset.get_asset_summary() for asset in assets]

    # Varlıkları risk puanına göre yüksekten düşüğe sıralayıp döndürür.
    def get_risk_ranking(self, limit: Optional[int] = None) -> List[AssetBase]:
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0):
            raise AssetValidationError("Sıralama limiti pozitif bir tam sayı olmalıdır.")
        ranked = sorted(self._repository.list_all(), reverse=True)
        return ranked[:limit] if limit is not None else ranked

    # Risk eşiğinin üzerindeki aktif varlıkları toplu olarak izole eder.
    def isolate_high_risk_assets(self, threshold: float = 8.0) -> List[AssetBase]:
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not (0.0 <= threshold <= 10.0):
            raise AssetValidationError("Risk eşiği 0 ile 10 arasında sayısal bir değer olmalıdır.")
        isolated_list: List[AssetBase] = []
        for asset in self._repository.filter_by_status("active"):
            if asset.calculate_risk_score() >= threshold:
                asset.isolate()
                self._repository.update(asset)
                isolated_list.append(asset)
                self._add_audit(f"Yüksek risk nedeniyle otomatik izole edildi: {asset.asset_id}")
        return isolated_list

    # Birim bazında varlık sayısı, kritik sayı ve risk ortalamasını raporlar.
    def calculate_unit_risk_report(self) -> Dict[str, Dict[str, Union[int, float]]]:
        grouped: Dict[str, List[AssetBase]] = {}
        for asset in self._repository:
            grouped.setdefault(asset.owner_unit, []).append(asset)

        report: Dict[str, Dict[str, Union[int, float]]] = {}
        for unit, assets in grouped.items():
            scores = [item.calculate_risk_score() for item in assets]
            report[unit] = {
                "asset_count": len(assets),
                "critical_count": sum(1 for item in assets if item.is_critical()),
                "average_risk": round(sum(scores) / len(scores), 2),
                "max_risk": round(max(scores), 2),
            }
        return report

    # Envanteri belirtilen JSON dosyasına kaydeder.
    def save_inventory(self, file_path: Union[str, Path]) -> int:
        count = self._repository.save_to_json(file_path)
        self._add_audit(f"Envanter kaydedildi: {count} varlık")
        return count

    # Belirtilen JSON dosyasından envanteri yükler.
    def load_inventory(self, file_path: Union[str, Path], clear_existing: bool = True) -> int:
        count = self._repository.load_from_json(file_path, clear_existing=clear_existing)
        self._add_audit(f"Envanter yüklendi: {count} varlık")
        return count

    # Servis düzeyindeki işlem kayıtlarının kopyasını döndürür.
    def get_audit_log(self) -> List[str]:
        return list(self._audit_log)

    # Emekli olmayan varlıklar arasında IP adresi çakışması olup olmadığını denetler.
    def _ensure_unique_ip(self, ip_address: str, exclude_asset_id: Optional[str] = None) -> None:
        existing = self._repository.find_by_ip(ip_address)
        if existing is None or existing.status == "retired":
            return
        if exclude_asset_id is not None and existing.asset_id == exclude_asset_id:
            return
        raise DuplicateAssetError(f"Bu IP adresi başka bir aktif varlıkta kayıtlı: {ip_address}")

    # Zaman damgalı servis denetim kaydı ekler.
    def _add_audit(self, message: str) -> None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._audit_log.append(f"[{timestamp}] {message}")