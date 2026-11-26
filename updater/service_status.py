#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Service status checker for systemd services.

Provides read-only systemd service status checking on Linux with:
- Short timeout to avoid hanging
- Reasonable caching to avoid continuous load
- No shell injection (uses subprocess with list args)
- No sudo required (systemctl is-active is read-only)
- Graceful fallback on Windows/non-systemd systems
"""

import subprocess
import time
import platform
from typing import Dict, Optional

# Service definitions
SERVICES = {
    'panel': {
        'name': 'Panel',
        'desc': 'Ứng dụng web',
        'unit': 'relay-manager.service'
    },
    'monitor': {
        'name': 'Monitor',
        'desc': 'Giám sát hệ thống',
        'unit': 'relay-monitor.service'
    },
    'worker': {
        'name': 'Worker',
        'desc': 'Tác vụ nền',
        'unit': 'relay-remote-worker.service'
    },
    'updater': {
        'name': 'Update Daemon',
        'desc': 'Tác vụ cập nhật',
        'unit': 'relay-updater.service'
    }
}

# Status mapping to Vietnamese with colors
STATUS_MAP = {
    'active': {'text': 'Hoạt động', 'class': 'active'},
    'inactive': {'text': 'Đã dừng', 'class': 'inactive'},
    'activating': {'text': 'Đang khởi động', 'class': 'starting'},
    'deactivating': {'text': 'Đang dừng', 'class': 'stopping'},
    'failed': {'text': 'Lỗi', 'class': 'failed'},
    'unknown': {'text': 'Không xác định', 'class': 'unknown'},
}

# Cache to avoid hammering systemd
_status_cache: Dict[str, tuple] = {}
_cache_ttl = 5.0  # seconds


def _check_systemd_service(unit_name: str, timeout: float = 2.0) -> Optional[str]:
    """Check systemd service status using systemctl is-active.

    Args:
        unit_name: systemd unit name (e.g. 'relay-manager.service')
        timeout: command timeout in seconds

    Returns:
        Status string ('active', 'inactive', 'failed', etc.) or None on error
    """
    try:
        # Use systemctl is-active - read-only, no sudo required
        result = subprocess.run(
            ['systemctl', 'is-active', unit_name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False  # Don't raise on non-zero exit (inactive returns 3)
        )

        # systemctl is-active returns status on stdout
        status = result.stdout.strip()

        # Map systemctl statuses to our standard set
        if status in ('active', 'inactive', 'activating', 'deactivating', 'failed'):
            return status
        return 'unknown'

    except subprocess.TimeoutExpired:
        return None
    except FileNotFoundError:
        # systemctl not found (non-systemd system)
        return None
    except Exception:
        return None


def get_service_status(use_cache: bool = True) -> Dict[str, dict]:
    """Get status of all configured services.

    Args:
        use_cache: Use cached results if still fresh

    Returns:
        Dict mapping service key to status info:
        {
            'panel': {
                'name': 'Panel',
                'desc': 'Ứng dụng web',
                'status': 'active',
                'status_text': 'Hoạt động',
                'status_class': 'active'
            },
            ...
        }
    """
    # Check if we're on Linux with systemd
    is_linux = platform.system() == 'Linux'

    # Check cache
    now = time.time()
    if use_cache and _status_cache:
        cached_time, cached_data = _status_cache.get('all', (0, None))
        if now - cached_time < _cache_ttl and cached_data:
            return cached_data

    result = {}

    for key, service_def in SERVICES.items():
        status = 'unknown'

        if is_linux:
            # Try to get real systemd status
            systemd_status = _check_systemd_service(service_def['unit'])
            if systemd_status:
                status = systemd_status

        # Map to Vietnamese text and CSS class
        status_info = STATUS_MAP.get(status, STATUS_MAP['unknown'])

        result[key] = {
            'name': service_def['name'],
            'desc': service_def['desc'],
            'status': status,
            'status_text': status_info['text'],
            'status_class': status_info['class']
        }

    # Cache result
    _status_cache['all'] = (now, result)

    return result


def clear_cache():
    """Clear service status cache (for testing)."""
    _status_cache.clear()
