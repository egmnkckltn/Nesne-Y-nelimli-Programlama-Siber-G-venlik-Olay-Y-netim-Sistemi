# Zafiyet modülü temel istisna sınıfını tanımlar.
class VulnerabilityModuleError(Exception):
    pass


# Geçersiz zafiyet verisi veya doğrulama hatasını temsil eder.
class VulnerabilityValidationError(VulnerabilityModuleError):
    pass


# İstenen zafiyet kaydı bulunamadığında fırlatılır.
class VulnerabilityNotFoundError(VulnerabilityModuleError):
    pass


# Kurallara aykırı durum geçişlerinde fırlatılır.
class InvalidVulnerabilityTransitionError(VulnerabilityModuleError):
    pass


# Aynı kimlikle mükerrer zafiyet eklenmek istendiğinde fırlatılır.
class DuplicateVulnerabilityError(VulnerabilityModuleError):
    pass


# Kapatılmış veya kabul edilmiş zafiyet değiştirilmek istendiğinde fırlatılır.
class VulnerabilityLockedError(VulnerabilityModuleError):
    pass