from typing import Any, Dict, List, Optional, Tuple
from app.modules.module_1.base import AssetBase
from app.modules.module_1.exceptions import AssetValidationError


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


# Varlık iş kurallarını depo üzerinden yöneten servis sınıfını tanımlar.
class AssetService:
    HIGH_RISK_THRESHOLD = 7.0

    # Servisi verilen veya yeni bir depo ile başlatır.
    def __init__(self, repository=None):
        from app.modules.module_1.repository import AssetRepository
        self._repository = repository if repository is not None else AssetRepository()

    # Servisin kullandığı depoyu döndürür.
    @property
    def repository(self):
        return self._repository

    # Yeni varlığı kaydeder ve geri döndürür.
    def register_asset(self, asset: AssetBase) -> AssetBase:
        self._repository.add(asset)
        return asset

    # Sözlük verisi ve tür adına göre varlık oluşturup kaydeder.
    def create_asset(self, asset_type: str, data: dict) -> AssetBase:
        types = {"server": ServerAsset, "workstation": WorkstationAsset, "network": NetworkDeviceAsset}
        if asset_type not in types:
            raise AssetValidationError(f"Bilinmeyen varlık türü: {asset_type}")
        return self.register_asset(types[asset_type].from_dict(data))

    # Kimliğe göre varlığı döndürür.
    def get_asset(self, asset_id: str) -> AssetBase:
        return self._repository.get_by_id(asset_id)

    # Varlığın kayıtlı olup olmadığını denetler.
    def asset_exists(self, asset_id: str) -> bool:
        return self._repository.exists(asset_id)

    # Varlığı ağdan izole eder.
    def isolate_asset(self, asset_id: str) -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        asset.isolate()
        return asset

    # İzole edilmiş varlığı aktif duruma geri alır.
    def restore_asset(self, asset_id: str) -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        asset.restore()
        return asset

    # Varlığı emekli duruma alır.
    def retire_asset(self, asset_id: str) -> AssetBase:
        asset = self._repository.get_by_id(asset_id)
        asset.retire()
        return asset

    # Varlığı depodan kaldırır.
    def delete_asset(self, asset_id: str) -> AssetBase:
        return self._repository.remove(asset_id)

    # Polimorfizm örneği 1: farklı varlık türlerinin risk puanlarını tek döngüde hesaplar.
    def calculate_all_risks(self) -> dict:
        return {asset.asset_id: asset.calculate_risk_score() for asset in self._repository.list_all()}

    # Polimorfizm örneği 2: her türün kendi özet metnini üreterek rapor oluşturur.
    def generate_inventory_report(self) -> str:
        lines = [asset.get_asset_summary() for asset in self._repository.list_all()]
        return "\n".join(lines) if lines else "Kayıtlı varlık yok."

    # Risk eşiğini aşan yüksek riskli varlıkları döndürür.
    def get_high_risk_assets(self, threshold: float = None) -> list:
        limit = self.HIGH_RISK_THRESHOLD if threshold is None else threshold
        return self._repository.filter_by_min_risk(limit)

    # Yüksek riskli aktif varlıkları otomatik olarak izole eder.
    def auto_isolate_high_risk(self, threshold: float = None) -> list:
        isolated = []
        for asset in self.get_high_risk_assets(threshold):
            if asset.status == "active":
                asset.isolate()
                isolated.append(asset)
        return isolated

    # Tüm varlıkların ortalama risk puanını hesaplar.
    def average_risk(self) -> float:
        scores = list(self.calculate_all_risks().values())
        return round(sum(scores) / len(scores), 2) if scores else 0.0

    # Varlık sayılarını durum ve tür bazında özetler.
    def get_statistics(self) -> dict:
        stats = {"total": len(self._repository), "by_status": self._repository.count_by_status(), "by_type": {}}
        for asset in self._repository.list_all():
            name = type(asset).__name__
            stats["by_type"][name] = stats["by_type"].get(name, 0) + 1
        return stats
