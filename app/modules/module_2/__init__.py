from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import (
    DuplicateVulnerabilityError,
    InvalidVulnerabilityTransitionError,
    VulnerabilityLockedError,
    VulnerabilityModuleError,
    VulnerabilityNotFoundError,
    VulnerabilityValidationError,
)
from app.modules.module_2.implementations import (
    ConfigurationVulnerability,
    SoftwareVulnerability,
    VulnerabilityService,
    WeakPasswordVulnerability,
)
from app.modules.module_2.repository import VulnerabilityRepository