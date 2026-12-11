from __future__ import annotations
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from app.modules.module_1.base import AssetBase
from app.modules.module_1.exceptions import (
    AssetNotFoundError,
    AssetValidationError,
    DuplicateAssetError,
    InvalidAssetStateError,
)
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.modules.module_1.repository import AssetRepository


# Sunucu varlıklarını işletim sistemi, açık portlar ve yama düzeyiyle modeller.
class ServerAsset(AssetBase):
    VALID_PATCH_LEVELS: Tuple[str, ...] = ("up_to_date", "pending", "outdated")
    PATCH_PENALTIES: Dict[str, float] = {"up_to_date": 0.0, "pending": 1.5, "outdated": 3.0}

    # Sunucu varlığını temel ve sunucuya özgü alanlarla başlatır.
    def __init__(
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
    ) -> None:
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.operating_system = operating_system
        self.is_internet_facing = is_internet_facing
        self.open_ports = open_ports if open_ports is not None else []
        self.patch_level = patch_level

    # Sunucunun işletim sistemini döndürür.
    @property
    def operating_system(self) -> str:
        return self._operating_system

    # İşletim sistemi bilgisini boş olmayacak biçimde doğrular.
    @operating_system.setter
    def operating_system(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("İşletim sistemi bilgisi boş olamaz.")
        self._operating_system = value.strip()

    # Sunucunun internete açık olup olmadığını döndürür.
    @property
    def is_internet_facing(self) -> bool:
        return self._is_internet_facing

    # İnternete açıklık bayrağını mantıksal tip olarak doğrular.
    @is_internet_facing.setter
    def is_internet_facing(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise AssetValidationError("İnternete açıklık değeri bool olmalıdır.")
        self._is_internet_facing = value

    # Açık port listesinin kopyasını döndürür.
    @property
    def open_ports(self) -> List[int]:
        return list(self._open_ports)

    # Açık port listesini geçerli port aralığına göre doğrular.
    @open_ports.setter
    def open_ports(self, value: List[int]) -> None:
        if not isinstance(value, list):
            raise AssetValidationError("Açık portlar liste tipinde olmalıdır.")
        cleaned: List[int] = []
        for port in value:
            if not self.is_valid_port(port):
                raise AssetValidationError(f"Geçersiz port numarası: {port}")
            if port not in cleaned:
                cleaned.append(port)
        self._open_ports = sorted(cleaned)

    # Sunucunun yama düzeyini döndürür.
    @property
    def patch_level(self) -> str:
        return self._patch_level

    # Yama düzeyini izin verilen değerlere göre doğrular.
    @patch_level.setter
    def patch_level(self, value: str) -> None:
        if not isinstance(value, str) or value not in self.VALID_PATCH_LEVELS:
            raise AssetValidationError(f"Geçersiz yama düzeyi: {value}")
        self._patch_level = value

    # Sunucuya yeni bir açık port ekler.
    def add_open_port(self, port: int) -> None:
        if not self.is_valid_port(port):
            raise AssetValidationError(f"Geçersiz port numarası: {port}")
        if port not in self._open_ports:
            self._open_ports.append(port)
            self._open_ports.sort()
            self._record_event(f"Açık port eklendi: {port}")

    # Sunucunun açık port listesinden belirtilen portu kaldırır.
    def remove_open_port(self, port: int) -> None:
        if port not in self._open_ports:
            raise AssetValidationError(f"Port listede bulunamadı: {port}")
        self._open_ports.remove(port)
        self._record_event(f"Açık port kapatıldı: {port}")

    # Sunucunun kritiklik, internet erişimi, port ve yama durumuna göre risk puanını hesaplar.
    def calculate_risk_score(self) -> float:
        if self.status == "retired":
            return 0.0
        score = self.get_criticality_weight(self.criticality) * 2.0
        if self._is_internet_facing:
            score += 2.5
        score += min(len(self._open_ports) * 0.35, 2.5)
        score += self.PATCH_PENALTIES[self._patch_level]
        if self.status == "isolated":
            score *= 0.4
        return round(min(score, 10.0), 2)

    # Sunucunun teknik özet bilgisini metin olarak döndürür.
    def get_asset_summary(self) -> str:
        exposure = "İnternete Açık" if self._is_internet_facing else "İç Ağ"
        return (
            f"Sunucu {self.name} ({self.ip_address}) | OS: {self._operating_system} | "
            f"{exposure} | Portlar: {len(self._open_ports)} | Yama: {self._patch_level} | "
            f"Risk: {self.calculate_risk_score()}"
        )

    # Sunucu alanlarını temel sözlüğe ekleyerek dışa aktarır.
    def to_dict(self) -> Dict[str, Any]:
        data = super().to_dict()
        data.update({
            "operating_system": self._operating_system,
            "is_internet_facing": self._is_internet_facing,
            "open_ports": list(self._open_ports),
            "patch_level": self._patch_level,
        })
        return data

    # Port numarasının 1 ile 65535 aralığında tam sayı olduğunu denetler.
    @staticmethod
    def is_valid_port(port: Any) -> bool:
        return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


# Son kullanıcı bilgisayarlarını kullanıcı adı ve güvenlik bileşenleriyle modeller.
class WorkstationAsset(AssetBase):
    VALID_ROLES: Tuple[str, ...] = ("standard", "privileged", "admin")
    ROLE_RISK_BONUS: Dict[str, float] = {"standard": 0.5, "privileged": 1.5, "admin": 2.5}

    # İş istasyonu varlığını temel ve kullanıcıya özgü alanlarla başlatır.
    def __init__(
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
    ) -> None:
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self.username = username
        self.disk_encrypted = disk_encrypted
        self.antivirus_active = antivirus_active
        self.user_role = user_role

    # Cihazı kullanan kişinin kullanıcı adını döndürür.
    @property
    def username(self) -> str:
        return self._username

    # Kullanıcı adını boş olmayacak biçimde doğrular.
    @username.setter
    def username(self, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise AssetValidationError("Kullanıcı adı boş olamaz.")
        self._username = value.strip()

    # Disk şifreleme durumunu döndürür.
    @property
    def disk_encrypted(self) -> bool:
        return self._disk_encrypted

    # Disk şifreleme durumunu bool tipinde doğrular.
    @disk_encrypted.setter
    def disk_encrypted(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise AssetValidationError("Disk şifreleme durumu bool olmalıdır.")
        self._disk_encrypted = value

    # Antivirüs koruma durumunu döndürür.
    @property
    def antivirus_active(self) -> bool:
        return self._antivirus_active

    # Antivirüs koruma durumunu bool tipinde doğrular.
    @antivirus_active.setter
    def antivirus_active(self, value: bool) -> None:
        if not isinstance(value, bool):
            raise AssetValidationError("Antivirüs durumu bool olmalıdır.")
        self._antivirus_active = value

    # Kullanıcının sistem yetki rolünü döndürür.
    @property
    def user_role(self) -> str:
        return self._user_role

    # Kullanıcı yetki rolünü izin verilen değerlere göre doğrular.
    @user_role.setter
    def user_role(self, value: str) -> None:
        if not isinstance(value, str) or value not in self.VALID_ROLES:
            raise AssetValidationError(f"Geçersiz kullanıcı rolü: {value}")
        self._user_role = value

    # Disk şifrelemeyi etkinleştirir ve geçmişe kaydeder.
    def enable_disk_encryption(self) -> None:
        if not self._disk_encrypted:
            self._disk_encrypted = True
            self._record_event("Disk şifreleme etkinleştirildi.")

    # Antivirüs koruma durumunu günceller ve geçmişe kaydeder.
    def set_antivirus_state(self, active: bool) -> None:
        self.antivirus_active = active
        state_text = "aktif" if active else "devre dışı"
        self._record_event(f"Antivirüs durumu güncellendi: {state_text}")

    # İş istasyonunun koruma bileşenleri ve yetki düzeyine göre risk puanını hesaplar.
    def calculate_risk_score(self) -> float:
        if self.status == "retired":
            return 0.0
        score = self.get_criticality_weight(self.criticality) * 1.5
        score += self.ROLE_RISK_BONUS[self._user_role]
        if not self._disk_encrypted:
            score += 2.0
        if not self._antivirus_active:
            score += 2.5
        if self.status == "isolated":
            score *= 0.35
        return round(min(score, 10.0), 2)

    # İş istasyonunun teknik özet bilgisini metin olarak döndürür.
    def get_asset_summary(self) -> str:
        enc_text = "Şifreli" if self._disk_encrypted else "Şifresiz"
        av_text = "AV Açık" if self._antivirus_active else "AV Kapalı"
        return (
            f"İş İstasyonu {self.name} ({self.ip_address}) | Kullanıcı: {self._username} ({self._user_role}) | "
            f"{enc_text} | {av_text} | Risk: {self.calculate_risk_score()}"
        )

    # İş istasyonu alanlarını temel sözlüğe ekleyerek dışa aktarır.
    def to_dict(self) -> Dict[str, Any]:
        data = super().to_dict()
        data.update({
            "username": self._username,
            "disk_encrypted": self._disk_encrypted,
            "antivirus_active": self._antivirus_active,
            "user_role": self._user_role,
        })
        return data


# Ağ cihazlarını port sayısı, aktif port yoğunluğu ve yazılım sürümüyle modeller.
class NetworkDeviceAsset(AssetBase):
    VALID_DEVICE_TYPES: Tuple[str, ...] = ("switch", "router", "firewall", "access_point")
    DEVICE_RISK_FACTORS: Dict[str, float] = {
        "switch": 1.0,
        "access_point": 1.5,
        "router": 2.0,
        "firewall": 2.5,
    }

    # Ağ cihazı varlığını temel ve ağa özgü alanlarla başlatır.
    def __init__(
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
    ) -> None:
        super().__init__(asset_id, name, ip_address, owner_unit, criticality, status)
        self._active_ports: int = 0
        self.port_count = port_count
        self.device_type = device_type
        self.active_ports = active_ports
        self.firmware_version = firmware_version

    # Cihazın toplam fiziksel port sayısını döndürür.
    @property
    def port_count(self) -> int:
        return self._port_count

    # Toplam port sayısını pozitif tam sayı olarak doğrular.
    @port_count.setter
    def port_count(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise AssetValidationError("Port sayısı sıfırdan büyük bir tam sayı olmalıdır.")
        if value < self._active_ports:
            raise AssetValidationError("Toplam port sayısı aktif port sayısından küçük olamaz.")
        self._port_count = value

    # Ağ cihazının türünü döndürür.
    @property
    def device_type(self) -> str:
        return self._device_type

    # Cihaz türünü desteklenen türlere göre doğrular.
    @device_type.setter
    def device_type(self, value: str) -> None:
        if not isinstance(value, str) or value not in self.VALID_DEVICE_TYPES:
            raise AssetValidationError(f"Geçersiz ağ cihazı türü: {value}")
        self._device_type = value

    # Cihazda kullanılan aktif port sayısını döndürür.
    @property
    def active_ports(self) -> int:
        return self._active_ports

    # Aktif port sayısını sıfır ile toplam port sayısı arasında doğrular.
    @active_ports.setter
    def active_ports(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= self._port_count):
            raise AssetValidationError("Aktif port sayısı 0 ile toplam port sayısı arasında olmalıdır.")
        self._active_ports = value

    # Cihazın yerleşik yazılım sürümünü döndürür.
    @property
    def firmware_version(self) -> str:
        return self._firmware_version

    # Yerleşik yazılım sürümünü boş olmayacak biçimde doğrular.
    @firmware_version.setter
    def firmware_version(self, value: str) -> None:
        if not self.is_valid_firmware(value):
            raise AssetValidationError(f"Geçersiz firmware sürümü: {value}")
        self._firmware_version = value.strip()

    # Aktif port kullanım yüzdesini hesaplar.
    def calculate_port_utilization(self) -> float:
        return round((self._active_ports / self._port_count) * 100.0, 2)

    # Cihazın firmware sürümünü günceller ve geçmişe kaydeder.
    def update_firmware(self, new_version: str) -> None:
        old_version = self._firmware_version
        self.firmware_version = new_version
        self._record_event(f"Firmware güncellendi: {old_version} -> {self._firmware_version}")

    # Ağ cihazının türü, kritikliği ve port yoğunluğuna göre risk puanını hesaplar.
    def calculate_risk_score(self) -> float:
        if self.status == "retired":
            return 0.0
        utilization_ratio = self._active_ports / self._port_count
        score = self.get_criticality_weight(self.criticality) * 1.8
        score += self.DEVICE_RISK_FACTORS[self._device_type]
        score += utilization_ratio * 2.0
        if self.status == "isolated":
            score *= 0.3
        return round(min(score, 10.0), 2)

    # Ağ cihazının teknik özet bilgisini metin olarak döndürür.
    def get_asset_summary(self) -> str:
        return (
            f"Ağ Cihazı {self.name} ({self.ip_address}) | Tür: {self._device_type} | "
            f"Port: {self._active_ports}/{self._port_count} (%{self.calculate_port_utilization()}) | "
            f"FW: {self._firmware_version} | Risk: {self.calculate_risk_score()}"
        )

    # Ağ cihazı alanlarını temel sözlüğe ekleyerek dışa aktarır.
    def to_dict(self) -> Dict[str, Any]:
        data = super().to_dict()
        data.update({
            "port_count": self._port_count,
            "device_type": self._device_type,
            "active_ports": self._active_ports,
            "firmware_version": self._firmware_version,
        })
        return data

    # Firmware sürüm metninin nokta ile ayrılmış sayısal biçimde olduğunu denetler.
    @staticmethod
    def is_valid_firmware(version: Any) -> bool:
        if not isinstance(version, str) or not version.strip():
            return False
        parts = version.strip().split(".")
        return 2 <= len(parts) <= 4 and all(part.isdigit() for part in parts)


# Varlık envanteri üzerinde iş kuralları, risk analizi ve durum yönetimini yürüten servis sınıfıdır.
class AssetService:
    NON_UPDATABLE_FIELDS: Tuple[str, ...] = ("asset_id", "status")

    # Servisi verilen depo ile başlatır; depo verilmezse yeni bir depo oluşturur.
    def __init__(self, repository: Optional[AssetRepository] = None) -> None:
        from app.modules.module_1.repository import AssetRepository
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

    # Varlığı başka bir birime devreder; emekli varlığa ve aynı birime devir reddedilir.
    def transfer_asset(self, asset_id: str, new_unit: str) -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        if asset.status == "retired":
            raise InvalidAssetStateError(f"Emekli varlık devredilemez: {asset.asset_id}")
        if isinstance(new_unit, str) and new_unit.strip() == asset.owner_unit:
            raise AssetValidationError(f"Varlık zaten bu birimde: {asset.owner_unit}")
        old_unit = asset.owner_unit
        asset.owner_unit = new_unit
        self._repository.update(asset)
        self._add_audit(f"Varlık devredildi: {asset.asset_id} ({old_unit} -> {asset.owner_unit})")
        return asset

    # İzole edilmiş varlıkları sahip birime göre gruplayıp sayar.
    def count_isolated_by_unit(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for asset in self._repository.filter_by_status("isolated"):
            counts[asset.owner_unit] = counts.get(asset.owner_unit, 0) + 1
        return counts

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
        return self._build_risk_report(lambda asset: asset.owner_unit)

    # Varlık türü bazında aynı raporu üretir; risk her alt sınıfın kendi hesabıyla bulunur.
    def calculate_type_risk_report(self) -> Dict[str, Dict[str, Union[int, float]]]:
        return self._build_risk_report(lambda asset: type(asset).__name__)

    # Varlıkları verilen anahtara göre gruplayıp sayı, kritik sayı ve risk özetini çıkarır.
    def _build_risk_report(self, key_func: Callable[[AssetBase], str]) -> Dict[str, Dict[str, Union[int, float]]]:
        grouped: Dict[str, List[AssetBase]] = {}
        for asset in self._repository:
            grouped.setdefault(key_func(asset), []).append(asset)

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
