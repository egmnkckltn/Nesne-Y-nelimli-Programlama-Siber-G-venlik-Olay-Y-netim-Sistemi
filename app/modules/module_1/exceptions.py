# Varlık modülü temel hata sınıfını tanımlar.
class AssetModuleError(Exception):
    pass


# Geçersiz varlık verisi veya doğrulama hatasını temsil eder.
class AssetValidationError(AssetModuleError):
    pass


# Varlık bulunamadığında fırlatılan hatayı temsil eder.
class AssetNotFoundError(AssetModuleError):
    pass


# Geçersiz durum geçişlerinde fırlatılan hatayı temsil eder.
class InvalidAssetStateError(AssetModuleError):
    pass
