from app.modules.module_2.base import VulnerabilityBase
from app.modules.module_2.exceptions import (
    DuplicateVulnerabilityError,
    InvalidVulnerabilityTransitionError,
    VulnerabilityLockedError,
    VulnerabilityModuleError,
    VulnerabilityNotFoundError,
    VulnerabilityValidationError,
)