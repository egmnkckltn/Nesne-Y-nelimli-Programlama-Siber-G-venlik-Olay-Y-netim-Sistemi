import json
import os
import tempfile
import unittest

from app.modules.module_1.base import AssetBase
from app.modules.module_1.exceptions import (
    AssetNotFoundError,
    AssetValidationError,
    DuplicateAssetError,
    InvalidAssetStateError,
)
from app.modules.module_1.implementations import AssetService, NetworkDeviceAsset, ServerAsset, WorkstationAsset
from app.modules.module_1.repository import AssetRepository


# Testlerde tekrar kullanılan örnek sunucuyu üretir.
def make_server(asset_id: str = "SRV-01", ip: str = "10.0.0.10", criticality: str = "high") -> ServerAsset:
    return ServerAsset(asset_id, "Web Sunucusu", ip, "Bilgi İşlem", criticality, "Ubuntu 24.04", True, [22, 443])


# Testlerde tekrar kullanılan örnek iş istasyonunu üretir.
def make_workstation(asset_id: str = "WS-01", ip: str = "10.0.1.20") -> WorkstationAsset:
    return WorkstationAsset(asset_id, "Muhasebe PC", ip, "Muhasebe", "medium", "ayse.k", False, False)


# Testlerde tekrar kullanılan örnek ağ cihazını üretir.
def make_network(asset_id: str = "NET-01", ip: str = "10.0.0.1") -> NetworkDeviceAsset:
    return NetworkDeviceAsset(asset_id, "Güvenlik Duvarı", ip, "Bilgi İşlem", "high", 16, "firewall", 12, "2.1.0")


# AssetBase soyut sınıfının ve ortak doğrulamaların testleri.
class TestAssetBase(unittest.TestCase):

    # Soyut sınıfın doğrudan örneklenemediğini doğrular.
    def test_abstract_class_cannot_be_instantiated(self):
        with self.assertRaises(TypeError):
            AssetBase("A1", "Ad", "10.0.0.1", "Birim", "low")

    # Varlık oluşturma testi: alanların atandığını ve varsayılan durumun aktif olduğunu doğrular.
    def test_asset_creation(self):
        asset = make_server()
        self.assertEqual((asset.asset_id, asset.ip_address, asset.owner_unit), ("SRV-01", "10.0.0.10", "Bilgi İşlem"))
        self.assertEqual((asset.criticality, asset.status), ("high", "active"))
        self.assertEqual(asset.operating_system, "Ubuntu 24.04")
        self.assertIsInstance(asset, AssetBase)

    # Geçersiz IP biçimi testi: hatalı IP ile varlık oluşturulamadığını doğrular.
    def test_invalid_ip_format(self):
        for bad_ip in ("10.0.0", "256.1.1.1", "10.0.0.1.5", "abc.def.ghi.jkl", ""):
            with self.assertRaises(AssetValidationError):
                ServerAsset("S5", "Ad", bad_ip, "Birim", "low", "Linux")

    # Geçerli ve geçersiz IP adreslerinin doğru ayırt edildiğini doğrular.
    def test_ip_validation(self):
        self.assertTrue(AssetBase.is_valid_ip("192.168.1.1"))
        self.assertTrue(AssetBase.is_valid_ip("::1"))
        self.assertFalse(AssetBase.is_valid_ip("300.1.1.1"))
        self.assertFalse(AssetBase.is_valid_ip(None))

    # Kritiklik ağırlıklarının doğru döndüğünü doğrular.
    def test_criticality_weight(self):
        self.assertEqual(AssetBase.get_criticality_weight("high"), 3.0)
        with self.assertRaises(AssetValidationError):
            AssetBase.get_criticality_weight("extreme")

    # Boş kimlik, geçersiz kritiklik ve IP değerlerinin reddedildiğini doğrular.
    def test_invalid_fields_rejected(self):
        with self.assertRaises(AssetValidationError):
            ServerAsset("  ", "Ad", "10.0.0.5", "Birim", "high", "Linux")
        with self.assertRaises(AssetValidationError):
            ServerAsset("S9", "Ad", "10.0.0.5", "Birim", "kritik", "Linux")
        with self.assertRaises(AssetValidationError):
            ServerAsset("S9", "Ad", "abc", "Birim", "high", "Linux")

    # Durum geçişlerinin kurallara uygun çalıştığını doğrular.
    def test_state_transitions(self):
        asset = make_server()
        asset.isolate()
        self.assertEqual(asset.status, "isolated")
        asset.restore()
        self.assertEqual(asset.status, "active")
        asset.retire()
        with self.assertRaises(InvalidAssetStateError):
            asset.isolate()

    # Aynı kimlikli varlıkların eşit sayıldığını doğrular.
    def test_equality_by_id(self):
        self.assertEqual(make_server("X1"), make_server("X1", ip="10.0.0.99"))
        self.assertNotEqual(make_server("X1"), make_server("X2"))


# Alt sınıfların çok biçimli davranışının testleri.
class TestAssetSubclasses(unittest.TestCase):

    # Her alt sınıfın risk puanını 0-10 aralığında ürettiğini doğrular.
    def test_risk_scores_in_range(self):
        for asset in (make_server(), make_workstation(), make_network()):
            score = asset.calculate_risk_score()
            self.assertIsInstance(score, float)
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 10.0)

    # Emekli varlığın risk puanının sıfır olduğunu doğrular.
    def test_retired_asset_has_zero_risk(self):
        asset = make_workstation()
        asset.retire()
        self.assertEqual(asset.calculate_risk_score(), 0.0)

    # İzole varlığın riskinin aktif duruma göre düştüğünü doğrular.
    def test_isolation_reduces_risk(self):
        asset = make_network()
        before = asset.calculate_risk_score()
        asset.isolate()
        self.assertLess(asset.calculate_risk_score(), before)

    # Özet metinlerinin türe özgü bilgi içerdiğini doğrular.
    def test_summaries_are_type_specific(self):
        self.assertIn("Ubuntu", make_server().get_asset_summary())
        self.assertIn("ayse.k", make_workstation().get_asset_summary())
        self.assertIn("firewall", make_network().get_asset_summary())

    # Ağ cihazında aktif port sayısının toplamı aşamayacağını doğrular.
    def test_network_active_ports_limit(self):
        with self.assertRaises(AssetValidationError):
            NetworkDeviceAsset("N2", "Anahtar", "10.0.2.1", "Bilgi İşlem", "low", 8, "switch", 9)

    # Firmware güncellemesinin geçmişe kaydedildiğini doğrular.
    def test_firmware_update_recorded(self):
        asset = make_network()
        asset.update_firmware("3.0.1")
        self.assertEqual(asset.firmware_version, "3.0.1")
        self.assertTrue(any("3.0.1" in event for event in asset.get_history()))

    # Sözlüğe aktarılan verinin alt sınıf alanlarını içerdiğini doğrular.
    def test_to_dict_contains_subclass_fields(self):
        data = make_network().to_dict()
        self.assertEqual(data["port_count"], 16)
        self.assertEqual(data["device_type"], "firewall")


# AssetRepository depo ve filtreleme metotlarının testleri.
class TestAssetRepository(unittest.TestCase):

    # Her testten önce örnek verili depo hazırlar.
    def setUp(self):
        self.repo = AssetRepository()
        for asset in (make_server(), make_workstation(), make_network()):
            self.repo.add(asset)

    # Ekleme, sayma ve kimlikle getirme işlemlerini doğrular.
    def test_add_and_get(self):
        self.assertEqual(len(self.repo), 3)
        self.assertEqual(self.repo.get_by_id("SRV-01").name, "Web Sunucusu")
        self.assertIn("WS-01", self.repo)

    # Aynı kimliğin ikinci kez eklenemediğini doğrular.
    def test_duplicate_rejected(self):
        with self.assertRaises(DuplicateAssetError):
            self.repo.add(make_server())

    # Olmayan varlık için bulunamadı hatasını doğrular.
    def test_missing_asset_raises(self):
        with self.assertRaises(AssetNotFoundError):
            self.repo.get_by_id("YOK-1")
        self.assertIsNone(self.repo.find_by_id("YOK-1"))

    # Kritiklik, tür, birim ve ada göre filtrelemeyi doğrular.
    def test_filters(self):
        self.assertEqual(len(self.repo.filter_by_criticality("high")), 2)
        self.assertEqual(len(self.repo.filter_by_type(WorkstationAsset)), 1)
        self.assertEqual(len(self.repo.filter_by_owner_unit("Muhasebe")), 1)
        self.assertEqual(len(self.repo.search_by_name("sunucu")), 1)

    # Duruma göre filtrelemenin izole varlıkları ayırdığını doğrular.
    def test_filter_by_status(self):
        self.repo.get_by_id("NET-01").isolate()
        self.assertEqual([a.asset_id for a in self.repo.filter_by_status("isolated")], ["NET-01"])
        self.assertEqual(len(self.repo.filter_by_status("active")), 2)

    # Silme işleminden sonra varlığın depoda kalmadığını doğrular.
    def test_remove(self):
        self.repo.remove("WS-01")
        self.assertNotIn("WS-01", self.repo)
        with self.assertRaises(AssetNotFoundError):
            self.repo.remove("WS-01")

    # JSON'a kaydedilen verinin geri yüklenebildiğini doğrular.
    def test_json_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "envanter.json")
            self.assertEqual(self.repo.save_to_json(path), 3)
            with open(path, encoding="utf-8") as handle:
                self.assertTrue(json.load(handle))
            other = AssetRepository()
            self.assertEqual(other.load_from_json(path), 3)
            self.assertEqual(other.get_by_id("NET-01").device_type, "firewall")


# AssetService iş kurallarının testleri.
class TestAssetService(unittest.TestCase):

    # Her testten önce örnek verili servis hazırlar.
    def setUp(self):
        self.service = AssetService()
        for asset in (make_server(), make_workstation(), make_network()):
            self.service.register_asset(asset)

    # Aynı IP adresiyle ikinci kaydın reddedildiğini doğrular.
    def test_duplicate_ip_rejected(self):
        with self.assertRaises((AssetValidationError, DuplicateAssetError)):
            self.service.register_asset(make_server("SRV-02", ip="10.0.0.10"))

    # Toplam ve ortalama risk hesaplarının tutarlı olduğunu doğrular.
    def test_risk_totals(self):
        total = self.service.calculate_total_risk()
        average = self.service.calculate_average_risk()
        self.assertAlmostEqual(average, round(total / 3, 2), places=1)

    # Risk sıralamasının azalan düzende olduğunu doğrular.
    def test_risk_ranking_sorted(self):
        scores = [a.calculate_risk_score() for a in self.service.get_risk_ranking()]
        self.assertEqual(scores, sorted(scores, reverse=True))

    # İzolasyon durumu testi: izole etme ve geri almanın durumu ve listeyi güncellediğini doğrular.
    def test_isolation_status(self):
        self.assertEqual(self.service.isolate_asset("SRV-01", "şüpheli trafik").status, "isolated")
        self.assertEqual([a.asset_id for a in self.service.list_isolated_assets()], ["SRV-01"])
        self.assertEqual(self.service.restore_asset("SRV-01").status, "active")
        self.assertEqual(self.service.list_isolated_assets(), [])
        self.service.retire_asset("WS-01")
        with self.assertRaises(InvalidAssetStateError):
            self.service.isolate_asset("WS-01")

    # Varlık güncellemenin doğrulanmış alanları değiştirdiğini ve hatalı girişi reddettiğini doğrular.
    def test_update_asset(self):
        updated = self.service.update_asset("WS-01", name="Muhasebe PC-2", criticality="high")
        self.assertEqual((updated.name, updated.criticality), ("Muhasebe PC-2", "high"))
        with self.assertRaises(AssetValidationError):
            self.service.update_asset("WS-01", ip_address="10.0.300.1")
        with self.assertRaises(AssetNotFoundError):
            self.service.update_asset("YOK-1", name="X")

    # Birime göre ve kritik varlık listelemelerini doğrular.
    def test_list_by_unit_and_critical(self):
        self.assertEqual({a.asset_id for a in self.service.list_by_unit("Bilgi İşlem")}, {"SRV-01", "NET-01"})
        self.assertEqual({a.asset_id for a in self.service.list_critical_assets()}, {"SRV-01", "NET-01"})
        self.service.isolate_asset("NET-01")
        self.assertEqual([a.asset_id for a in self.service.list_critical_assets(active_only=True)], ["SRV-01"])

    # Yüksek riskli varlıkların otomatik izole edildiğini doğrular.
    def test_isolate_high_risk(self):
        isolated = self.service.isolate_high_risk_assets(threshold=8.0)
        self.assertTrue(isolated)
        self.assertTrue(all(asset.status == "isolated" for asset in isolated))

    # Durum değişikliklerinin denetim kaydına yazıldığını doğrular.
    def test_audit_log(self):
        self.service.isolate_asset("WS-01", "test")
        self.assertTrue(any("WS-01" in entry for entry in self.service.get_audit_log()))

    # Çok biçimli özet üretiminin her varlık için bir satır verdiğini doğrular.
    def test_inventory_summaries(self):
        self.assertEqual(len(self.service.generate_inventory_summaries()), 3)

    # Tür bazlı risk raporunun her alt sınıf için ayrı satır ürettiğini doğrular.
    def test_type_risk_report(self):
        report = self.service.calculate_type_risk_report()
        self.assertEqual(set(report), {"ServerAsset", "WorkstationAsset", "NetworkDeviceAsset"})
        self.assertEqual(report["ServerAsset"]["asset_count"], 1)
        net_risk = round(self.service.get_asset("NET-01").calculate_risk_score(), 2)
        self.assertEqual(report["NetworkDeviceAsset"]["max_risk"], net_risk)
        self.assertEqual(self.service.calculate_unit_risk_report()["Bilgi İşlem"]["asset_count"], 2)

    # Birim devrinin kaydı güncellediğini, aynı birime ve emekli varlığa devri reddettiğini doğrular.
    def test_transfer_asset(self):
        moved = self.service.transfer_asset("WS-01", "İnsan Kaynakları")
        self.assertEqual(moved.owner_unit, "İnsan Kaynakları")
        self.assertEqual(self.service.list_by_unit("Muhasebe"), [])
        with self.assertRaises(AssetValidationError):
            self.service.transfer_asset("WS-01", "İnsan Kaynakları")
        with self.assertRaises(AssetValidationError):
            self.service.transfer_asset("WS-01", "   ")
        self.service.retire_asset("SRV-01")
        with self.assertRaises(InvalidAssetStateError):
            self.service.transfer_asset("SRV-01", "Muhasebe")

    # İzole varlıkların birime göre sayıldığını, geri alınınca sayımdan düştüğünü doğrular.
    def test_count_isolated_by_unit(self):
        self.assertEqual(self.service.count_isolated_by_unit(), {})
        self.service.isolate_asset("WS-01", "test")
        self.assertEqual(self.service.count_isolated_by_unit(), {self.service.get_asset("WS-01").owner_unit: 1})
        self.service.restore_asset("WS-01", "test")
        self.assertEqual(self.service.count_isolated_by_unit(), {})


if __name__ == "__main__":
    unittest.main()
