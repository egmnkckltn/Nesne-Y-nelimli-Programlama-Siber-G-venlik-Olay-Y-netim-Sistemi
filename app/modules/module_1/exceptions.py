# Varlık modülüne ait tüm özel hataların temel sınıfıdır.
class AssetError(Exception):
    pass


# Varlık alanları veya giriş verileri geçersiz olduğunda fırlatılır.
class AssetValidationError(AssetError):
    pass


# Geçersiz bir varlık durumu geçişi denendiğinde fırlatılır.
class InvalidAssetStateError(AssetError):
    pass


# Aranan varlık veya veri dosyası bulunamadığında fırlatılır.
class AssetNotFoundError(AssetError):
    pass


# Aynı kimliğe sahip ikinci bir varlık eklenmeye çalışıldığında fırlatılır.
class DuplicateAssetError(AssetError):
    pass