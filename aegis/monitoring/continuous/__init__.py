"""Continuous endpoint monitoring service, change detection, buffering, and health."""

from aegis.monitoring.continuous.buffer import BufferedStoreWriter
from aegis.monitoring.continuous.detector import ChangeDetector
from aegis.monitoring.continuous.health import MonitorHealth, MonitorState, ResourceLimits
from aegis.monitoring.continuous.instance_lock import (
    InstanceAlreadyRunningError,
    InstanceLock,
)
from aegis.monitoring.continuous.service import ContinuousMonitorConfig, ContinuousMonitorService

__all__ = [
    "BufferedStoreWriter",
    "ChangeDetector",
    "ContinuousMonitorConfig",
    "ContinuousMonitorService",
    "InstanceAlreadyRunningError",
    "InstanceLock",
    "MonitorHealth",
    "MonitorState",
    "ResourceLimits",
]
