/**
 * Relay Manager - Update Panel JavaScript
 * Collapsible sections, form helpers, changelog rendering from release notes,
 * copy-to-clipboard for commit hashes. No network calls, no form changes.
 */
(function () {
  'use strict';

  var STORAGE_PREFIX = 'upd-collapsible-';
  var SVG_NS = 'http://www.w3.org/2000/svg';

  var storageGet = function (key) {
    try { return window.localStorage.getItem(key); } catch (e) { return null; }
  };
  var storageSet = function (key, value) {
    try { window.localStorage.setItem(key, value); } catch (e) { /* private mode */ }
  };

  // ========================================================================
  // Collapsible sections (default closed, state persisted per section)
  // ========================================================================

  var setCollapsible = function (btn, content, open, persist) {
    content.hidden = !open;
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    var section = btn.closest('.upd-collapsible');
    if (section) section.classList.toggle('is-open', open);
    if (persist) storageSet(STORAGE_PREFIX + btn.dataset.target, open ? 'open' : 'closed');
  };

  var openCollapsible = function (btn, content) { setCollapsible(btn, content, true, true); };
  var closeCollapsible = function (btn, content) { setCollapsible(btn, content, false, true); };
  var toggleCollapsible = function () {
    var content = document.getElementById(this.dataset.target);
    if (!content) return;
    setCollapsible(this, content, content.hidden, true);
  };

  var initCollapsibles = function () {
    document.querySelectorAll('.upd-collapsible-btn[data-target]').forEach(function (btn) {
      var content = document.getElementById(btn.dataset.target);
      if (!content) return;
      setCollapsible(btn, content, storageGet(STORAGE_PREFIX + btn.dataset.target) === 'open', false);
      btn.addEventListener('click', toggleCollapsible);
    });
  };

  // ========================================================================
  // Form interactions (unchanged behaviour)
  // ========================================================================

  var initFormInteractions = function () {
    var applyEnabled = document.getElementById('apply_enabled');
    var applyRestart = document.getElementById('apply_restart');
    var restartCommand = document.getElementById('restart_command');

    if (applyEnabled && applyRestart) {
      applyEnabled.addEventListener('change', function () {
        applyRestart.disabled = !this.checked;
        if (!this.checked) applyRestart.checked = false;
      });
      applyRestart.disabled = !applyEnabled.checked;
    }

    // Intercept apply form submit with AJAX to stay on page
    var applyForm = document.querySelector('.upd-apply-form');
    if (applyForm) {
      applyForm.addEventListener('submit', function (e) {
        e.preventDefault();

        // Restart command validation
        if (applyRestart && applyRestart.checked && !(restartCommand && restartCommand.value.trim())) {
          if (!window.confirm('Tự khởi động lại đang bật nhưng lệnh khởi động lại trống. Tiếp tục mà không khởi động lại?')) {
            return;
          }
        }

        // Built-in browser confirmation
        if (!window.confirm('Cập nhật mã nguồn panel ngay bây giờ? Dịch vụ có thể khởi động lại sau khi cập nhật.')) {
          return;
        }

        // Lock button immediately and prevent duplicate submissions
        if (_applySubmitted) return;
        _applySubmitted = true;
        var applyBtn = document.querySelector('[data-upd-apply-btn]');
        if (applyBtn) {
          applyBtn.disabled = true;
          applyBtn.textContent = 'Đang xử lý...';
        }

        // Submit via fetch to prevent page navigation
        var formData = new FormData(applyForm);
        fetch(applyForm.action, {
          method: 'POST',
          body: formData,
          credentials: 'same-origin',
          redirect: 'manual'
        })
        .then(function (response) {
          // Production returns a redirect with a flash message, while a
          // compatible test server may return JSON. Both mean the request
          // reached the endpoint; status polling is authoritative.
          if (response.type === 'error' || (response.status >= 400 && response.status !== 0)) {
            throw new Error('HTTP ' + response.status);
          }
          startStatusPolling();
          showNotification('Đã gửi yêu cầu cập nhật. Đang theo dõi tiến trình...', 'info');
        })
        .catch(function (err) {
          console.error('Apply request failed:', err);
          showNotification('Không thể gửi yêu cầu cập nhật. Vui lòng thử lại.', 'error');
          if (applyBtn) {
            applyBtn.disabled = false;
            applyBtn.innerHTML = '<svg class="upd-icon upd-icon-sm" aria-hidden="true"><use href="#upd-icon-download"></use></svg> <span>Cập nhật ngay</span>';
          }
          _applySubmitted = false;
        });
      });
    }

    // Intercept check form submit with AJAX
    var checkForm = document.querySelector('.upd-check-form');
    if (checkForm) {
      checkForm.addEventListener('submit', function (e) {
        e.preventDefault();
        var checkBtn = checkForm.querySelector('button[type="submit"]');
        if (checkBtn) {
          checkBtn.disabled = true;
          var originalHTML = checkBtn.innerHTML;
          checkBtn.innerHTML = '<svg class="upd-icon upd-icon-sm" aria-hidden="true"><use href="#upd-icon-refresh"></use></svg> <span>Đang kiểm tra...</span>';
        }

        var formData = new FormData(checkForm);
        fetch(checkForm.action, {
          method: 'POST',
          body: formData,
          credentials: 'same-origin',
          redirect: 'manual'
        })
        .then(function () {
          // Reload page to show new check results
          setTimeout(function () {
            window.location.reload();
          }, 500);
        })
        .catch(function (err) {
          console.error('Check request failed:', err);
          showNotification('Không thể kiểm tra cập nhật. Vui lòng thử lại.', 'error');
          if (checkBtn) {
            checkBtn.disabled = false;
            checkBtn.innerHTML = originalHTML;
          }
        });
      });
    }
  };

  // ========================================================================
  // Changelog: build commit rows from plain release notes when the backend
  // only provides `state.notes`. Uses DOM APIs only (no innerHTML).
  // ========================================================================

  var TYPE_RE = /^(feat|fix|perf|refactor|docs|chore|style|test|build|ci|revert)(\([^)]*\))?!?:\s*/i;
  var SHA_RE = /\b[0-9a-f]{7,40}\b/i;
  var TYPE_ICON = { feat: 'plus-circle', fix: 'bug', perf: 'zap', other: 'commit' };
  var TYPE_LABEL = { feat: 'feat', fix: 'fix', perf: 'perf', other: 'khác' };

  var inferType = function (text) {
    var t = text.toLowerCase();
    if (/^(sửa|khắc phục|vá|fix)/.test(t)) return 'fix';
    if (/^(tối ưu|tăng tốc|giảm thời gian|perf)/.test(t)) return 'perf';
    return 'feat';
  };

  var parseNotes = function (raw) {
    var items = [];
    var current = null;
    raw.split(/\r?\n/).forEach(function (line) {
      var trimmed = line.trim();
      if (!trimmed || /^#/.test(trimmed) || items.length >= 60) return;
      var isBullet = /^[-*•]\s+/.test(trimmed);
      var text = trimmed.replace(/^[-*•]\s+/, '');

      if (!isBullet && current && /^\s{2,}/.test(line)) {
        current.body = current.body ? current.body + ' ' + text : text;
        return;
      }

      var sha = '';
      var m = text.match(SHA_RE);
      if (m && /[a-f]/i.test(m[0]) && /[0-9]/.test(m[0])) {
        sha = m[0];
        text = text.replace(m[0], '').replace(/\(\s*\)|\[\s*\]/g, '').replace(/\s{2,}/g, ' ')
          .replace(/^[\s:–-]+|[\s:–-]+$/g, '');
      }

      var type;
      var tm = text.match(TYPE_RE);
      if (tm) {
        type = tm[1].toLowerCase();
        text = text.slice(tm[0].length);
      } else {
        type = inferType(text);
      }
      if (!TYPE_ICON[type]) type = 'other';

      var title = text;
      var body = '';
      var sep = text.match(/\s[—–]\s|\s-\s/);
      if (sep) {
        title = text.slice(0, sep.index);
        body = text.slice(sep.index + sep[0].length);
      }
      if (!title.trim()) return;
      current = { type: type, title: title.trim(), body: body.trim(), sha: sha };
      items.push(current);
    });
    return items;
  };

  var svgIcon = function (name, extraClass) {
    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'upd-icon' + (extraClass ? ' ' + extraClass : ''));
    svg.setAttribute('aria-hidden', 'true');
    var use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', '#upd-icon-' + name);
    svg.appendChild(use);
    return svg;
  };

  var el = function (tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text) node.textContent = text;
    return node;
  };

  var buildCopyButton = function (sha) {
    var btn = el('button', 'upd-copy-btn');
    btn.type = 'button';
    btn.setAttribute('data-copy', sha);
    btn.setAttribute('title', 'Sao chép mã commit');
    btn.setAttribute('aria-label', 'Sao chép mã commit ' + sha.slice(0, 7));
    btn.appendChild(svgIcon('copy', 'upd-copy-idle'));
    btn.appendChild(svgIcon('check', 'upd-copy-done'));
    return btn;
  };

  var buildCommit = function (item) {
    var li = el('li', 'upd-commit upd-commit-' + item.type);
    var iconWrap = el('span', 'upd-commit-icon');
    iconWrap.setAttribute('aria-hidden', 'true');
    iconWrap.appendChild(svgIcon(TYPE_ICON[item.type]));
    li.appendChild(iconWrap);

    var copy = el('div', 'upd-commit-copy');
    copy.appendChild(el('strong', '', item.title));
    if (item.body) copy.appendChild(el('span', '', item.body));
    li.appendChild(copy);

    var meta = el('div', 'upd-commit-meta');
    meta.appendChild(el('span', 'upd-commit-tag', TYPE_LABEL[item.type]));
    if (item.sha) {
      var shaWrap = el('span', 'upd-commit-sha');
      shaWrap.appendChild(el('code', '', item.sha.slice(0, 7)));
      shaWrap.appendChild(buildCopyButton(item.sha));
      meta.appendChild(shaWrap);
    }
    li.appendChild(meta);
    return li;
  };

  var initChangelog = function () {
    var raw = document.querySelector('[data-upd-notes]');
    var list = document.querySelector('[data-upd-commit-list]');
    if (!raw || !list || list.children.length) return;
    var items = parseNotes(raw.textContent || '');
    if (!items.length) return;

    items.forEach(function (item) { list.appendChild(buildCommit(item)); });
    list.hidden = false;
    raw.hidden = true;

    // Counts rendered by the server win; only fill them when unknown.
    document.querySelectorAll('[data-upd-commit-count]').forEach(function (node) {
      if (node.textContent.trim() === '' || node.textContent.trim() === '0') node.textContent = String(items.length);
    });
    document.querySelectorAll('[data-upd-commit-unit][data-unit-notes]').forEach(function (node) {
      node.textContent = node.getAttribute('data-unit-notes');
    });
    document.querySelectorAll('[data-upd-commit-side], [data-upd-commit-total]').forEach(function (node) {
      node.hidden = false;
    });
  };

  // ========================================================================
  // Copy commit hash
  // ========================================================================

  var copyText = function (text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      if (ok) resolve(); else reject(new Error('copy failed'));
    });
  };

  var announce = function (message) {
    var live = document.querySelector('[data-upd-live]');
    if (!live) return;
    live.textContent = '';
    window.setTimeout(function () { live.textContent = message; }, 30);
  };

  var flashCopy = function (btn, ok) {
    btn.classList.remove('is-copied', 'is-failed');
    btn.classList.add(ok ? 'is-copied' : 'is-failed');
    btn.setAttribute('title', ok ? 'Đã sao chép' : 'Không sao chép được');
    announce(ok ? 'Đã sao chép mã commit' : 'Không sao chép được mã commit');
    window.clearTimeout(btn._updTimer);
    btn._updTimer = window.setTimeout(function () {
      btn.classList.remove('is-copied', 'is-failed');
      btn.setAttribute('title', 'Sao chép mã commit');
    }, 1600);
  };

  var initCopyButtons = function () {
    document.addEventListener('click', function (e) {
      var target = e.target;
      var btn = target && target.closest ? target.closest('.upd-copy-btn') : null;
      if (!btn) return;
      var text = btn.getAttribute('data-copy');
      if (!text) return;
      copyText(text).then(function () { flashCopy(btn, true); }, function () { flashCopy(btn, false); });
    });
  };

  // ========================================================================
  // Status polling for real-time progress tracking
  // ========================================================================

  var _statusPollTimer = null;
  var _pollCount = 0;
  var _lastUpdating = false;
  var _applySubmitted = false;
  var TERMINAL_STATUSES = {
    'completed': 'success',
    'success': 'success',
    'failed': 'failed',
    'error': 'failed',
    'rollback': 'rollback',
    'rollback_success': 'rollback_success',
    'rollback_failed': 'rollback_failed'
  };

  var startStatusPolling = function () {
    if (_statusPollTimer) return; // Already polling

    _pollCount = 0;
    updateDaemonStatus(); // Immediate first poll

    _statusPollTimer = window.setInterval(function () {
      updateDaemonStatus();
      _pollCount++;

      // Auto-stop polling after 10 minutes idle (120 polls × 5s)
      if (_pollCount > 120 && !_lastUpdating) {
        stopStatusPolling();
      }
    }, 5000); // Poll every 5 seconds during update
  };

  var stopStatusPolling = function () {
    if (_statusPollTimer) {
      window.clearInterval(_statusPollTimer);
      _statusPollTimer = null;
    }
  };

  /**
   * Update service status display from API data.
   */
  var updateServiceStatus = function (services) {
    var serviceList = document.querySelector('[data-upd-services]');
    if (!serviceList || !services) return;

    var serviceKeys = ['panel', 'monitor', 'worker', 'updater'];
    var serviceElements = serviceList.querySelectorAll('.upd-service');

    serviceKeys.forEach(function (key, index) {
      var serviceData = services[key];
      var element = serviceElements[index];
      if (!serviceData || !element) return;

      // Remove all status classes
      element.className = 'upd-service upd-service-' + serviceData.status_class;

      // Update badge text
      var badge = element.querySelector('.upd-service-badge');
      if (badge) {
        badge.textContent = serviceData.status_text;
      }
    });
  };

  /**
   * Trigger backend re-check to sync version state after update completion,
   * then reload page. This ensures current_version and update_available are
   * re-computed from actual VERSION file.
   */
  var triggerReCheckThenReload = function () {
    var checkForm = document.querySelector('.upd-check-form');
    if (!checkForm) {
      window.setTimeout(function () { window.location.reload(); }, 1500);
      return;
    }

    var formData = new FormData(checkForm);
    fetch(checkForm.action, {
      method: 'POST',
      body: formData,
      credentials: 'same-origin',
      redirect: 'manual'
    })
    .then(function (response) {
      // Check completed (or redirected), now reload to show updated state
      window.setTimeout(function () { window.location.reload(); }, 1000);
    })
    .catch(function (err) {
      console.error('Re-check failed:', err);
      // Reload anyway to show partial state
      window.setTimeout(function () { window.location.reload(); }, 1000);
    });
  };

  var showNotification = function (message, type) {
    // Simple inline notification - could be enhanced with toast UI
    var banner = document.querySelector('.upd-banner-state');
    if (!banner) return;

    var notification = document.createElement('div');
    notification.className = 'upd-inline-notification upd-notification-' + (type || 'info');
    notification.textContent = message;
    notification.style.cssText = 'margin-top: 8px; padding: 8px 12px; border-radius: 4px; font-size: 14px;';

    if (type === 'error') {
      notification.style.backgroundColor = 'rgba(220, 38, 38, 0.1)';
      notification.style.color = '#dc2626';
    } else if (type === 'success') {
      notification.style.backgroundColor = 'rgba(34, 197, 94, 0.1)';
      notification.style.color = '#22c55e';
    } else {
      notification.style.backgroundColor = 'rgba(59, 130, 246, 0.1)';
      notification.style.color = '#3b82f6';
    }

    banner.appendChild(notification);

    // Auto-remove after 5 seconds
    window.setTimeout(function () {
      if (notification.parentNode) {
        notification.parentNode.removeChild(notification);
      }
    }, 5000);
  };

  // ========================================================================
  // Fetch daemon status and update service status in UI
  // ========================================================================

  var updateDaemonStatus = function () {
    fetch('/update/api/status', {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      credentials: 'same-origin'
    })
    .then(function (response) {
      if (!response.ok) throw new Error('API error');
      return response.json();
    })
    .then(function (data) {
      if (!data.ok) return;

      // Update service status if available
      if (data.services) {
        updateServiceStatus(data.services);
      }

      // Track queued/running state from both daemon and persisted panel state.
      var state = data.state || {};
      var applyStatus = state.apply_status || '';
      var isUpdating = !!data.applying || ['queued', 'running'].indexOf(applyStatus) !== -1 ||
        (data.daemon_status && data.daemon_status !== 'idle');
      var terminalResult = TERMINAL_STATUSES[data.daemon_status] || TERMINAL_STATUSES[applyStatus];

      // A terminal daemon result is shown before refreshing the data panels.
      if (_applySubmitted && terminalResult) {
        var terminalMessage = {
          success: 'Cập nhật thành công.',
          failed: 'Cập nhật thất bại.',
          rollback_success: 'Cập nhật thất bại, rollback thành công.',
          rollback_failed: 'Cập nhật và rollback đều thất bại.'
        }[terminalResult] || 'Tiến trình cập nhật đã kết thúc.';
        showNotification(terminalMessage, terminalResult === 'success' ? 'success' : 'error');
        _applySubmitted = false;
        stopStatusPolling();
        fetchHistory();

        // Trigger backend re-check to sync version state, then reload
        if (terminalResult === 'success' || terminalResult === 'rollback_success') {
          showNotification('Đang đồng bộ phiên bản...', 'info');
          triggerReCheckThenReload();
        } else {
          window.setTimeout(function () { window.location.reload(); }, 1500);
        }
        return;
      }

      // Detect transition from an active transaction to idle.
      if (_applySubmitted && _lastUpdating && !isUpdating) {
        showNotification('Tiến trình cập nhật đã kết thúc. Đang tải lại dữ liệu...', 'success');
        _applySubmitted = false;
        stopStatusPolling();
        fetchHistory();
        triggerReCheckThenReload();
        return;
      }
      _lastUpdating = isUpdating;

      // Update daemon service status
      var services = document.querySelectorAll('.upd-service');
      services.forEach(function (serviceEl) {
        var nameEl = serviceEl.querySelector('.upd-service-name strong');
        if (!nameEl) return;
        var serviceName = nameEl.textContent.trim();

        if (serviceName === 'Update Daemon') {
          serviceEl.classList.remove('upd-service-unknown', 'upd-service-down');
          if (data.daemon_alive) {
            serviceEl.classList.add('upd-service-ok');
            var badge = serviceEl.querySelector('.upd-service-badge');
            if (badge) badge.textContent = 'Hoạt động';
          } else {
            serviceEl.classList.add('upd-service-down');
            var badge = serviceEl.querySelector('.upd-service-badge');
            if (badge) badge.textContent = 'Không hoạt động';
          }
        }
      });

      // Update real progress from daemon state
      updateProgress(data);

      // Update apply button state
      updateApplyButton(data);
    })
    .catch(function (err) {
      console.warn('Failed to fetch daemon status:', err);
    });
  };

  var updateProgress = function (data) {
    var progressContainer = document.querySelector('[data-upd-progress]');
    if (!progressContainer) return;

    var state = data.state || {};
    var isUpdating = data.applying || (data.daemon_status && data.daemon_status !== 'idle');

    if (isUpdating) {
      progressContainer.hidden = false;
      var statusEl = progressContainer.querySelector('[data-upd-progress-status]');
      var stepEl = progressContainer.querySelector('[data-upd-progress-step]');
      var barEl = progressContainer.querySelector('[data-upd-progress-bar]');

      if (statusEl && data.daemon_status) {
        var statusText = {
          'idle': 'Chờ',
          'updating': 'Đang cập nhật',
          'verifying': 'Đang xác minh',
          'rollback': 'Đang rollback',
          'completed': 'Hoàn thành'
        }[data.daemon_status] || data.daemon_status;
        statusEl.textContent = statusText;
      }

      if (stepEl && data.daemon_step) {
        stepEl.textContent = data.daemon_step;
      }

      if (barEl && typeof data.daemon_progress === 'number') {
        var progress = Math.max(0, Math.min(100, data.daemon_progress));
        barEl.style.width = progress + '%';
        barEl.setAttribute('aria-valuenow', progress);
      }
    } else {
      progressContainer.hidden = true;
    }
  };

  var updateApplyButton = function (data) {
    var applyBtn = document.querySelector('[data-upd-apply-btn]');
    if (!applyBtn) return;

    var state = data.state || {};
    var canUpdate = data.daemon_alive &&
                    !data.applying &&
                    state.update_available &&
                    state.latest_version;

    applyBtn.disabled = !canUpdate;

    if (!data.daemon_alive) {
      applyBtn.title = 'Daemon không hoạt động';
    } else if (data.applying) {
      applyBtn.title = 'Đang cập nhật';
    } else if (!state.update_available) {
      applyBtn.title = 'Không có bản cập nhật';
    } else {
      applyBtn.title = 'Cập nhật ngay';
    }
  };

  // ========================================================================
  // Fetch update history from backend API
  // ========================================================================

  var fetchHistory = function () {
    var historyList = document.querySelector('[data-upd-history-list]');
    if (!historyList) return;

    fetch('/update/api/history?limit=10', {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      credentials: 'same-origin'
    })
    .then(function (response) {
      if (!response.ok) throw new Error('API error');
      return response.json();
    })
    .then(function (data) {
      if (!data.ok || !data.history || !data.history.length) {
        historyList.innerHTML = '<div class="upd-empty-state">Chưa có lịch sử cập nhật</div>';
        return;
      }

      historyList.innerHTML = '';
      data.history.forEach(function (entry) {
        var item = document.createElement('div');
        item.className = 'upd-history-item';

        var resultClass = {
          'success': 'upd-history-success',
          'failed': 'upd-history-failed',
          'rollback_success': 'upd-history-rollback',
          'rollback_failed': 'upd-history-rollback-failed'
        }[entry.result] || 'upd-history-unknown';
        item.classList.add(resultClass);

        var resultText = {
          'success': 'Thành công',
          'failed': 'Thất bại',
          'rollback_success': 'Rollback thành công',
          'rollback_failed': 'Rollback thất bại'
        }[entry.result] || entry.result;

        var time = new Date(entry.ended_at * 1000);
        var timeStr = time.toLocaleString('vi-VN', {
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
          hour: '2-digit',
          minute: '2-digit'
        });

        var duration = entry.duration ? Math.round(entry.duration) + 's' : '';

        item.innerHTML = [
          '<div class="upd-history-header">',
          '  <span class="upd-history-versions">',
          '    <strong>' + (entry.source_version || 'N/A') + '</strong>',
          '    → <strong>' + (entry.target_version || 'N/A') + '</strong>',
          '  </span>',
          '  <span class="upd-history-result">' + resultText + '</span>',
          '</div>',
          '<div class="upd-history-meta">',
          '  <span class="upd-history-time">' + timeStr + '</span>',
          duration ? '  <span class="upd-history-duration">' + duration + '</span>' : '',
          entry.commit_sha ? '  <span class="upd-history-commit">' + entry.commit_sha.substring(0, 7) + '</span>' : '',
          '</div>',
          entry.error_message ? '<div class="upd-history-error">' + entry.error_message + '</div>' : '',
          entry.rollback_result ? '<div class="upd-history-rollback-info">Rollback: ' + entry.rollback_result + '</div>' : '',
          entry.final_version ? '<div class="upd-history-final">Phiên bản cuối: ' + entry.final_version + '</div>' : ''
        ].join('');

        historyList.appendChild(item);
      });
    })
    .catch(function (err) {
      console.warn('Failed to fetch history:', err);
      historyList.innerHTML = '<div class="upd-empty-state">Không thể tải lịch sử</div>';
    });
  };

  // ========================================================================
  // Fetch real commit data from backend API
  // ========================================================================

  var fetchCommits = function () {
    var list = document.querySelector('[data-upd-commit-list]');
    if (!list || list.children.length) return;

    fetch('/update/api/commits', {
      method: 'GET',
      headers: { 'Accept': 'application/json' },
      credentials: 'same-origin'
    })
    .then(function (response) {
      if (!response.ok) throw new Error('API error');
      return response.json();
    })
    .then(function (data) {
      if (!data.ok || !data.commits || !data.commits.length) {
        initChangelog();
        return;
      }

      data.commits.forEach(function (commit) {
        var item = {
          type: 'other',
          title: commit.message || '',
          body: commit.author ? 'bởi ' + commit.author : '',
          sha: commit.full_sha || commit.sha || ''
        };

        var title = item.title.toLowerCase();
        if (/^(sửa|fix|khắc phục)/.test(title)) item.type = 'fix';
        else if (/^(feat|tính năng|thêm)/.test(title)) item.type = 'feat';
        else if (/^(perf|tối ưu)/.test(title)) item.type = 'perf';

        list.appendChild(buildCommit(item));
      });

      list.hidden = false;

      var total = data.total || data.commits.length;
      document.querySelectorAll('[data-upd-commit-count]').forEach(function (node) {
        if (node.textContent.trim() === '' || node.textContent.trim() === '0') {
          node.textContent = String(total);
        }
      });
      document.querySelectorAll('[data-upd-commit-side], [data-upd-commit-total]').forEach(function (node) {
        node.hidden = false;
      });
    })
    .catch(function (err) {
      console.warn('Failed to fetch commits:', err);
      initChangelog();
    });
  };

  // ========================================================================
  // Init
  // ========================================================================
  // Auto-reload while an update/rollback runs is handled by the template
  // (single 5s reload), so no duplicate timer is started here.

  var init = function () {
    initCollapsibles();
    initFormInteractions();
    updateDaemonStatus();
    fetchCommits();
    fetchHistory();
    initCopyButtons();
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

  window.UpdatePanel = {
    openCollapsible: openCollapsible,
    closeCollapsible: closeCollapsible,
    toggleCollapsible: toggleCollapsible,
    parseNotes: parseNotes
  };
})();
